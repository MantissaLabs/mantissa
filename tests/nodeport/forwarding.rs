#[path = "capacity.rs"]
mod capacity;
#[path = "policy_updates.rs"]
mod policy_updates;

use super::{
    NODEPORT_HTTP_PORT, NODEPORT_HTTP_REMAP_PORT, NODEPORT_RESPONSE, NODEPORT_UDP_PORT, http_get,
    privileged_nodeport_artifact_dir, privileged_nodeport_task_template,
    privileged_nodeport_udp_task_template, remove_service_via_rpc, send_ipv4_on_link,
    udp_echo_with_socket, wait_for_service_status,
};
use crate::common;
use crate::source_keys::{SOURCE_PREFIXES_MAP, SOURCE_RULE_BITS, SourcePrefix, source_prefix};
use anyhow::{Context, bail};
use aya::maps::{LpmTrie, Map, MapData, MapError, lpm_trie::Key};
use common::convergence::wait_until;
use common::privileged_networking::{
    PrivilegedBpfArtifacts, PrivilegedTestGuard, add_interface_address, create_nodeport_network,
    create_privileged_node, delete_interface_address, delete_privileged_network,
    privileged_network_interfaces, privileged_test_network, privileged_test_subnet,
    privileged_test_subnet_v6, run_isolated_privileged_test,
};
use etherparse::PacketBuilder;
use mantissa::config::{NodePortConfig, NodePortSourceMode};
use mantissa::network::nodeport::{NodePortProtocol, NodePortRuntimeState, NodePortSelector};
use mantissa::network::types::NetworkStatus;
use mantissa::server::headless::HeadlessNode;
use mantissa::services::types::{ServicePortProtocol, ServiceStatus};
use mantissa_client::ingress::IngressEndpoint;
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nlink::NETNS_RUN_DIR;
use nlink::netlink::link::{BridgeLink, VethLink};
use nlink::netlink::namespace::Netns;
use nlink::netlink::nftables::{BaseChain, Chain, Family, FilterHook, Priority, Rule};
use nlink::netlink::route::{Ipv4Route, RouteType};
use nlink::netlink::{Connection, Nftables, Route};
use socket2::{Domain, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;
use uuid::Uuid;

const TEST_CHILD: &str = "MANTISSA_NODEPORT_FORWARDING_TEST_CHILD";
const UPLINK: &str = "np-uplink";
const CLIENT_LINK: &str = "np-client";
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const PUBLIC_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x42, 0, 0, 0, 0, 1);
const CLIENT_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x42, 0, 0, 0, 0, 2);
const OTHER_CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const SECOND_ALLOWED_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
const SHARED_CLIENT_PORT: u16 = 40000;
const CONTROL_SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const CONTROL_PORT: u16 = 19001;
const FIREWALL_TABLE: &str = "nodeport_test";
const FORWARD_CHAIN: &str = "forward";
const EXTERNAL_HTTP_TIMEOUT: Duration = Duration::from_secs(1);
const EPHEMERAL_PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// Isolate the publisher so forwarding and loopback changes cannot affect other tests.
async fn isolate_publisher() -> anyhow::Result<()> {
    unshare(CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS)?;
    mount_private_filesystems()?;
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
    std::fs::write(EPHEMERAL_PORT_RANGE, "32768 60999")?;
    Connection::<Route>::new()?.set_link_up("lo").await?;
    Ok(())
}

/// Provide a VXLAN underlay without exposing the publisher's loopback sockets to the host.
pub(super) async fn isolated_underlay() -> anyhow::Result<Connection<Route>> {
    isolate_publisher().await?;

    let route = Connection::<Route>::new()?;
    route
        .add_link(BridgeLink::new("underlay").stp(false))
        .await?;
    route
        .add_address_by_name("underlay", Ipv4Addr::new(192, 0, 2, 254).into(), 24)
        .await?;
    route.set_link_up("underlay").await?;

    Ok(route)
}

/// Give the publisher private links, BPF pins and named network namespaces.
fn mount_private_filesystems() -> anyhow::Result<()> {
    mount::<str, str, str, str>(None, "/", None, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None)?;

    // Sysfs must list the publisher's links. NodePort uses fixed paths for its BPF pins.
    mount(
        Some("sysfs"),
        "/sys",
        Some("sysfs"),
        MsFlags::empty(),
        None::<&str>,
    )?;
    mount(
        Some("bpffs"),
        "/sys/fs/bpf",
        Some("bpf"),
        MsFlags::empty(),
        None::<&str>,
    )?;

    // On a fresh host the mount point may not exist until the first Netns::create.
    std::fs::create_dir_all(NETNS_RUN_DIR).context("create the network namespace directory")?;

    mount(
        Some("tmpfs"),
        NETNS_RUN_DIR,
        Some("tmpfs"),
        MsFlags::empty(),
        None::<&str>,
    )
    .context("mount a private network namespace directory")
}

/// Join the publisher and an external client by veth so the request enters the public TC hook.
async fn connect_external_client() -> anyhow::Result<Netns> {
    let client = std::thread::spawn(|| -> anyhow::Result<_> {
        unshare(CloneFlags::CLONE_NEWNET)?;
        Ok(Netns::current()?)
    })
    .join()
    .expect("create the client namespace on a separate thread")?;

    // Reserve the test's shared source port for explicit binds by using a separate range
    // for automatic client ports.
    client.run(|| std::fs::write(EPHEMERAL_PORT_RANGE, "20000 29999"))??;

    let publisher_route = Connection::<Route>::new()?;
    let client_route = Connection::<Route>::new_in(&client)?;
    publisher_route
        .add_link(VethLink::new(UPLINK, CLIENT_LINK).peer_netns_fd(&client))
        .await?;
    publisher_route
        .add_address_by_name(UPLINK, PUBLIC_IP.into(), 24)
        .await?;
    client_route
        .add_address_by_name(CLIENT_LINK, CLIENT_IP.into(), 24)
        .await?;
    client_route
        .add_address_by_name(CLIENT_LINK, OTHER_CLIENT_IP.into(), 24)
        .await?;
    client_route
        .add_address_by_name(CLIENT_LINK, SECOND_ALLOWED_IP.into(), 24)
        .await?;
    publisher_route.set_link_up(UPLINK).await?;
    client_route.set_link_up(CLIENT_LINK).await?;
    Ok(client)
}

/// Start the IPv4 test publisher on the veth that receives traffic from the client namespace.
/// Keep the guard alive while the node uses the private config and state directory.
async fn start_ipv4_publisher(
    artifacts: &PrivilegedBpfArtifacts,
    configure_nodeport: impl FnOnce(&mut NodePortConfig),
) -> (PrivilegedTestGuard, Box<HeadlessNode>) {
    let config = PrivilegedTestGuard::apply(|config| {
        config.network.wireguard.enabled = false;
        config.network.wireguard.manage_firewall = false;
        config.network.bpf.attach = true;
        artifacts.apply_to(config);
        config.network.nodeport.enabled = true;
        config.network.nodeport.iface = Some(UPLINK.to_string());
        config.network.nodeport.ip = Some(PUBLIC_IP.to_string());
        config.network.nodeport.source_mode = NodePortSourceMode::SnatPublisher;
        configure_nodeport(&mut config.network.nodeport);
        config.network.advertise_addr = Some("127.0.0.1:6578".to_string());
    });
    let node = create_privileged_node().await;
    (config, node)
}

/// Connect and read in the client namespace, where the public IP is reached through the veth.
fn get_from_external_client(
    client: &Netns,
    source: IpAddr,
    addr: SocketAddr,
) -> anyhow::Result<String> {
    client.run(|| {
        let stream = connect_from(SocketAddr::from((source, 0)), addr)?;
        read_http_reply(stream, addr)
    })?
}

/// Bind the requested client address and port before connecting so both test clients can
/// deliberately use the same source port.
fn connect_from(source: SocketAddr, target: SocketAddr) -> anyhow::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(target), Type::STREAM, None)?;
    socket
        .bind(&source.into())
        .context("bind the selected client address")?;
    socket
        .connect_timeout(&target.into(), EXTERNAL_HTTP_TIMEOUT)
        .context("connect from the external namespace")?;
    Ok(TcpStream::from(socket))
}

/// Read the backend response from an already-connected socket. The test can establish both
/// connections before either sends an HTTP request or closes.
fn read_http_reply(mut stream: TcpStream, addr: SocketAddr) -> anyhow::Result<String> {
    stream.set_read_timeout(Some(EXTERNAL_HTTP_TIMEOUT))?;
    stream.set_write_timeout(Some(EXTERNAL_HTTP_TIMEOUT))?;
    write_http_request(&mut stream, addr)?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Send the request separately so the test can change the route while the TCP socket is open.
fn write_http_request(stream: &mut TcpStream, addr: SocketAddr) -> io::Result<()> {
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
}

/// Count restored replies and unrelated traffic separately. Both enter on host-access
/// and leave on the same uplink, so the second rule proves forwarding still runs there.
async fn install_forwarding_drops(
    firewall: &Connection<Nftables>,
    host_access: &str,
    selector: NodePortSelector,
) -> anyhow::Result<()> {
    let forward = Chain::new(FIREWALL_TABLE, FORWARD_CHAIN)?
        .family(Family::Ip)
        .base(BaseChain::filter(FilterHook::Forward, Priority::Filter));
    let drop_reply = Rule::new(FIREWALL_TABLE, FORWARD_CHAIN)
        .family(Family::Ip)
        .match_iif(host_access)
        .match_oif(UPLINK)
        .match_saddr_v4(PUBLIC_IP, 32)
        .match_daddr_v4(CLIENT_IP, 32);
    let drop_reply = match selector.protocol {
        NodePortProtocol::Tcp => drop_reply.match_tcp_sport(selector.port),
        NodePortProtocol::Udp => drop_reply.match_udp_sport(selector.port),
    }
    .counter()
    .drop();
    let drop_control = Rule::new(FIREWALL_TABLE, FORWARD_CHAIN)
        .family(Family::Ip)
        .match_iif(host_access)
        .match_oif(UPLINK)
        .match_saddr_v4(CONTROL_SOURCE, 32)
        .match_daddr_v4(CLIENT_IP, 32)
        .match_udp_dport(CONTROL_PORT)
        .counter()
        .drop();

    firewall
        .transaction()
        .add_table(FIREWALL_TABLE, Family::Ip)
        .add_chain(forward)
        .add_rule(drop_reply)
        .add_rule(drop_control)
        .commit(firewall)
        .await?;
    Ok(())
}

/// Verify the forwarding rules saw the control packet and no restored NodePort reply.
async fn assert_only_control_reached_forwarding(firewall: &Connection<Nftables>) {
    let rules = firewall
        .list_rules(FIREWALL_TABLE, Family::Ip)
        .await
        .expect("read the two forwarding counters");
    let [reply_rule, control_rule] = rules.as_slice() else {
        panic!(
            "expected a reply rule and a control rule, found {}",
            rules.len()
        );
    };

    assert_eq!(
        reply_rule.counter().expect("read the reply counter").0,
        0,
        "the restored reply should leave before the forwarding chain"
    );
    assert!(
        control_rule.counter().expect("read the control counter").0 > 0,
        "the unrelated packet should still hit the forwarding drop"
    );
}

/// Send a UDP packet across the host-access veth, like a backend reply, without a NodePort
/// allocation. The ordinary Linux forwarding path should receive it.
async fn send_forwarding_control(
    route: &Connection<Route>,
    host_peer: &str,
    host_access: &str,
) -> anyhow::Result<()> {
    let link = route
        .get_link_by_name(host_access)
        .await?
        .context("find the receiving side of the host-access veth")?;
    let mac = link.address().context("read the host-access address")?;
    let payload = b"plain forwarded traffic";
    let packet = PacketBuilder::ipv4(CONTROL_SOURCE.octets(), CLIENT_IP.octets(), 64)
        .udp(CONTROL_PORT, CONTROL_PORT);
    let mut bytes = Vec::with_capacity(packet.size(payload.len()));
    packet.write(&mut bytes, payload)?;

    send_ipv4_on_link(host_peer, Some(mac.try_into()?), &bytes)
}

/// Read the publisher's endpoint report through the same RPC used by the CLI.
async fn ingress_endpoints(
    node: &HeadlessNode,
    service_id: Uuid,
    ready_only: bool,
) -> anyhow::Result<Vec<IngressEndpoint>> {
    let mut request = node.clients.cluster.ingress.endpoints_request();
    {
        let mut filter = request.get().init_filter();
        filter.set_service(service_id.to_string());
        filter.set_ready_only(ready_only);
    }

    let response = request.send().promise.await?;
    let endpoints = response.get()?.get_endpoints()?;
    endpoints
        .iter()
        .map(IngressEndpoint::from_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("decode the service's ingress endpoints")
}

/// Change only the reply interface's forwarding setting. Discovery should close external
/// access while the local socket remains usable, then restore the same manifest's grant.
async fn assert_forwarding_setting_controls_readiness(
    node: &HeadlessNode,
    service_id: Uuid,
    host_access: &str,
    client: &Netns,
    source: IpAddr,
    addr: SocketAddr,
) {
    let before = ingress_endpoints(node, service_id, true)
        .await
        .expect("read the ready endpoint before disabling forwarding");
    let [ready] = before.as_slice() else {
        panic!("expected one ready endpoint before disabling forwarding: {before:?}");
    };
    let (directory, family) = if addr.is_ipv4() {
        ("ipv4", "IPv4")
    } else {
        ("ipv6", "IPv6")
    };
    let path = format!("/proc/sys/net/{directory}/conf/{host_access}/forwarding");
    let disabled =
        format!("{family} forwarding is disabled on host-access interface {host_access}");

    std::fs::write(&path, "0").expect("disable forwarding on the reply interface");
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(50),
            || async {
                ingress_endpoints(node, service_id, false)
                    .await
                    .expect("read the external publication while forwarding is disabled")
                    .iter()
                    .any(|endpoint| {
                        !endpoint.ready
                            && endpoint
                                .detail
                                .as_ref()
                                .is_some_and(|detail| detail.contains(&disabled))
                    })
            }
        )
        .await,
        "discovery should report that {family} forwarding is disabled on {host_access}"
    );

    let degraded = ingress_endpoints(node, service_id, false)
        .await
        .expect("read the degraded endpoint");
    let [endpoint] = degraded.as_slice() else {
        panic!("the degraded report should still list the installed socket: {degraded:?}");
    };
    assert_eq!(
        endpoint.node_ip, ready.node_ip,
        "keep the installed address"
    );
    assert_eq!(
        endpoint.generation, ready.generation,
        "keep the deployed generation"
    );
    assert_eq!(endpoint.applied_manifest_id, ready.applied_manifest_id);
    assert_eq!(
        endpoint.applied_source_cidrs,
        Some(Vec::new()),
        "report the empty grant"
    );
    assert!(
        ingress_endpoints(node, service_id, true)
            .await
            .expect("filter the ready endpoints")
            .is_empty(),
        "a socket that can only serve local clients should be excluded from ready endpoints when its external grant is disabled"
    );

    let local_reply = http_get(&addr.to_string())
        .await
        .expect("local clients should still reach the backend while forwarding is disabled");
    assert!(
        local_reply.contains(NODEPORT_RESPONSE),
        "unexpected local reply: {local_reply}"
    );

    let nodeport = node.controllers.networks.nodeport_manager();
    let status = nodeport.status().await;
    assert_eq!(status.state, NodePortRuntimeState::Degraded);
    let before_flows = status
        .flow_diagnostics
        .expect("read the flow counters before trying external access");
    let error = get_from_external_client(client, source, addr)
        .expect_err("an external client should be denied while forwarding is disabled");
    assert_eq!(
        error.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut)
    );
    let after_flows = nodeport
        .status()
        .await
        .flow_diagnostics
        .expect("read the counters after the denied request");
    assert!(
        after_flows.source_policy_drops > before_flows.source_policy_drops,
        "ingress should deny the request before forwarding it"
    );
    assert_eq!(
        after_flows.flow_creates, before_flows.flow_creates,
        "a denied client should not create a flow"
    );

    std::fs::write(path, "1").expect("enable forwarding on the reply interface");
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(50),
            || async {
                ingress_endpoints(node, service_id, true)
                    .await
                    .expect("wait for the endpoint to become ready again")
                    .contains(ready)
            }
        )
        .await,
        "the same deployment and source ranges should become ready without a restart"
    );

    let restored_reply = get_from_external_client(client, source, addr)
        .expect("external clients should reach the backend once forwarding is enabled");
    assert!(
        restored_reply.contains(NODEPORT_RESPONSE),
        "unexpected external reply: {restored_reply}"
    );
}

// Verify an admitted reply survives the forwarding rule that used to drop it.
local_test!(nodeport_external_reply_survives_forwarding_drop, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };

    // The namespace and mount changes must happen in a child, outside the other test runtimes.
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::nodeport_external_reply_survives_forwarding_drop",
            TEST_CHILD,
        );
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("connect the external namespace");
    let addr = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_REMAP_PORT));
    let addr_text = addr.to_string();

    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_nodeport_network(
        &node,
        privileged_test_network(
            "nodeport-forwarding",
            "NodePort test with a separate client namespace",
            &privileged_test_subnet(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await;
    let mut template = privileged_nodeport_task_template(
        network.id,
        "nodeport-forwarding",
        NODEPORT_RESPONSE,
        NODEPORT_HTTP_PORT,
        NODEPORT_HTTP_REMAP_PORT,
    );
    let allowed_source = format!("{CLIENT_IP}/32");
    let second_source = format!("{SECOND_ALLOWED_IP}/32");
    template.public_source_cidrs = vec![
        allowed_source.clone(),
        second_source.clone(),
        "2001:db8:20::/48".into(),
    ];
    let service_id = node
        .controllers
        .services
        .submit_deployment(
            Uuid::new_v4(),
            "nodeport-forwarding",
            "NodePort forwarding test",
            vec![template],
        )
        .await
        .expect("deploy the published HTTP service");

    let local_ready = wait_until(Duration::from_secs(60), Duration::from_millis(100), || async {
        let endpoints = node.controllers.networks.public_endpoint_snapshots().await;
        let published = endpoints
            .iter()
            .any(|endpoint| endpoint.key.service_id == service_id && endpoint.ready);
        published
            && matches!(http_get(&addr_text).await, Ok(response) if response.contains(NODEPORT_RESPONSE))
    })
    .await;
    if !local_ready {
        let nodeport = node.controllers.networks.nodeport_manager().status().await;
        let service = node
            .controllers
            .services
            .registry()
            .get(service_id)
            .expect("read the service after the host-local request failed")
            .expect("the published service still exists");
        let status = service.status();
        let public_detail = service.public_endpoint_detail();
        let last_request = http_get(&addr_text).await;
        panic!(
            "host-local request to {addr_text} should reach the backend. Service status {status:?}, publication detail {public_detail:?}, NodePort status {nodeport:?}, last request {last_request:?}"
        );
    }

    let service = node
        .controllers
        .services
        .registry()
        .get(service_id)
        .expect("read the selected deployment")
        .expect("the deployed service still exists");
    let endpoints = ingress_endpoints(&node, service_id, true)
        .await
        .expect("read ready ingress endpoints");
    let [endpoint] = endpoints.as_slice() else {
        panic!("the service should expose one ready endpoint: {endpoints:?}");
    };

    assert_eq!(endpoint.applied_manifest_id, Some(service.manifest_id));
    assert_eq!(endpoint.generation, service.service_epoch);
    assert_eq!(
        endpoint.applied_source_cidrs,
        Some(vec![allowed_source, second_source])
    );

    let open_reply = get_from_external_client(&client, CLIENT_IP.into(), addr)
        .expect("external client should connect with forwarding allowed");
    assert!(
        open_reply.contains(NODEPORT_RESPONSE),
        "unexpected external reply: {open_reply}"
    );

    // Keep both connections open together so the test checks simultaneous ownership of the
    // source port. Closing the first connection before opening the second would miss the collision.
    client
        .run(|| -> anyhow::Result<()> {
            let first = connect_from((CLIENT_IP, SHARED_CLIENT_PORT).into(), addr)?;
            let second = connect_from((SECOND_ALLOWED_IP, SHARED_CLIENT_PORT).into(), addr)?;

            for (name, stream) in [("first", first), ("second", second)] {
                let reply = read_http_reply(stream, addr)?;
                assert!(
                    reply.contains(NODEPORT_RESPONSE),
                    "{name} client should receive its backend reply"
                );
            }
            Ok(())
        })
        .expect("enter the client namespace")
        .expect("both clients should connect using the same source port");

    let nodeport = node.controllers.networks.nodeport_manager();
    let before = nodeport.status().await;
    let denied = get_from_external_client(&client, OTHER_CLIENT_IP.into(), addr)
        .expect_err("the address outside the manifest range must be dropped");
    let after = nodeport.status().await;

    assert_eq!(
        denied.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut),
        "a denied client should get no response: {denied:#}"
    );
    assert!(
        after.ingress_stats.expect("read ingress stats").drops
            > before
                .ingress_stats
                .expect("read previous ingress stats")
                .drops,
        "NodePort ingress should count the drop for the denied client"
    );
    let before_flows = before
        .flow_diagnostics
        .expect("read previous flow diagnostics");
    let after_flows = after.flow_diagnostics.expect("read flow diagnostics");
    assert_eq!(
        after_flows.flow_creates, before_flows.flow_creates,
        "a denied client must not create a NodePort flow"
    );
    assert!(
        after_flows.source_policy_drops > before_flows.source_policy_drops,
        "the source policy counter should record the rejected requests"
    );

    let response = node
        .clients
        .cluster
        .node
        .info_request()
        .send()
        .promise
        .await
        .expect("read the publisher's node info");
    let info = response
        .get()
        .expect("decode node info response")
        .get_info()
        .expect("read node info");
    let flow_diagnostics = info
        .get_nodeport()
        .expect("read NodePort info")
        .get_flow_diagnostics()
        .expect("read the reported NodePort counters");
    assert!(
        flow_diagnostics.get_source_policy_drops() >= after_flows.source_policy_drops,
        "node info should report the source policy drops observed by the manager"
    );

    let [_vxlan, _bridge, host_peer, host_access] = privileged_network_interfaces(network.id);
    let firewall = Connection::<Nftables>::new().expect("open publisher firewall");
    let selector = NodePortSelector::new(NODEPORT_HTTP_REMAP_PORT, NodePortProtocol::Tcp);
    install_forwarding_drops(&firewall, &host_access, selector)
        .await
        .expect("install the controlled forwarding drop");

    let route = Connection::<Route>::new().expect("open the publisher route socket");
    route
        .flush_neighbors(UPLINK)
        .await
        .expect("clear the publisher's neighbor cache before the first redirected reply");
    send_forwarding_control(&route, &host_peer, &host_access)
        .await
        .expect("send an ordinary packet through the forwarding path");

    let external_reply = get_from_external_client(&client, CLIENT_IP.into(), addr)
        .expect("the reply hook should route the external reply with an empty neighbor cache");
    let local_reply = http_get(&addr_text)
        .await
        .expect("the publisher should still reach the backend");
    assert!(
        external_reply.contains(NODEPORT_RESPONSE),
        "unexpected external reply: {external_reply}"
    );
    assert!(
        local_reply.contains(NODEPORT_RESPONSE),
        "unexpected local reply: {local_reply}"
    );
    assert_only_control_reached_forwarding(&firewall).await;

    let mut live_connection = client
        .run(|| connect_from(SocketAddr::from((CLIENT_IP, 0)), addr))
        .expect("enter the client namespace")
        .expect("establish a connection before changing the route");
    live_connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("bound the wait for the retransmitted reply");
    let blackhole = Ipv4Route::new(CLIENT_IP, 32).route_type(RouteType::Blackhole);
    let drops_before = nodeport
        .status()
        .await
        .egress_stats
        .expect("read reply stats")
        .drops;

    route
        .add_route(blackhole.clone())
        .await
        .expect("block the current client's route");
    write_http_request(&mut live_connection, addr).expect("send on the already open connection");
    assert!(
        wait_until(
            Duration::from_secs(5),
            Duration::from_millis(50),
            || async {
                nodeport
                    .status()
                    .await
                    .egress_stats
                    .is_some_and(|stats| stats.drops > drops_before)
            }
        )
        .await,
        "the reply hook should count a drop when the client's route is blocked"
    );

    route
        .del_route(blackhole)
        .await
        .expect("restore the current client's route");
    let mut recovered_reply = String::new();
    live_connection
        .read_to_string(&mut recovered_reply)
        .expect("receive the retransmitted reply");
    assert!(
        recovered_reply.contains(NODEPORT_RESPONSE),
        "the existing connection should use the restored route: {recovered_reply}"
    );

    assert_forwarding_setting_controls_readiness(
        &node,
        service_id,
        &host_access,
        &client,
        CLIENT_IP.into(),
        addr,
    )
    .await;

    // Withdrawal must release the socket even when the original address cannot pass preflight.
    delete_interface_address(UPLINK, PUBLIC_IP.into(), 24)
        .await
        .expect("remove the public address before withdrawing the service");
    remove_service_via_rpc(&node.clients.cluster.services, service_id).await;
    assert!(
        wait_until(
            Duration::from_secs(15),
            Duration::from_millis(100),
            || async {
                node.controllers
                    .networks
                    .nodeport_manager()
                    .status()
                    .await
                    .active_ports
                    == 0
            }
        )
        .await,
        "service removal should withdraw the selector while the public address is absent"
    );

    add_interface_address(UPLINK, PUBLIC_IP.into(), 24)
        .await
        .expect("restore the public address for the rebind check");
    TcpListener::bind(addr).expect("service withdrawal should release the original public bind");

    delete_privileged_network(&node, network.id).await;
});

// Verify that the IPv6 reply reaches the client with Linux forwarding set to drop it.
local_test!(nodeport_external_ipv6_reply_survives_forwarding_drop, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::nodeport_external_ipv6_reply_survives_forwarding_drop",
            TEST_CHILD,
        );
        return;
    }

    isolate_publisher()
        .await
        .expect("isolate the IPv6 publisher");
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")
        .expect("enable IPv6 forwarding in the publisher namespace");
    let client = connect_external_client()
        .await
        .expect("connect the external namespace");

    // The link is private to this test. The explicit addresses can be used immediately.
    std::fs::write(format!("/proc/sys/net/ipv6/conf/{UPLINK}/accept_dad"), "0")
        .expect("disable duplicate address detection on the test uplink");
    client
        .run(|| {
            std::fs::write(
                format!("/proc/sys/net/ipv6/conf/{CLIENT_LINK}/accept_dad"),
                "0",
            )
        })
        .expect("enter the client namespace")
        .expect("disable duplicate address detection on the test client link");
    add_interface_address(UPLINK, PUBLIC_IPV6.into(), 64)
        .await
        .expect("assign the public IPv6 address");
    Connection::<Route>::new_in(&client)
        .expect("open the client route socket")
        .add_address_by_name(CLIENT_LINK, CLIENT_IPV6.into(), 64)
        .await
        .expect("assign the client IPv6 address");

    let _config = PrivilegedTestGuard::apply(|config| {
        config.network.wireguard.enabled = false;
        config.network.wireguard.manage_firewall = false;
        config.network.bpf.attach = true;
        artifacts.apply_to(config);
        config.network.nodeport.enabled = true;
        config.network.nodeport.iface = Some(UPLINK.to_string());
        config.network.nodeport.ip = Some(PUBLIC_IPV6.to_string());
        config.network.advertise_addr = Some("127.0.0.1:6578".to_string());
    });
    let node = create_privileged_node().await;
    let network = create_nodeport_network(
        &node,
        privileged_test_network(
            "nodeport-forwarding-v6",
            "NodePort IPv6 forwarding test network",
            &privileged_test_subnet_v6(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await;
    let mut template = privileged_nodeport_task_template(
        network.id,
        "nodeport-forwarding-v6",
        NODEPORT_RESPONSE,
        NODEPORT_HTTP_PORT,
        NODEPORT_HTTP_REMAP_PORT,
    );
    template.public_source_cidrs = vec![format!("{CLIENT_IPV6}/128")];
    let service_id = node
        .controllers
        .services
        .submit_deployment(
            Uuid::new_v4(),
            "nodeport-forwarding-v6",
            "nodeport-forwarding-v6",
            vec![template],
        )
        .await
        .expect("deploy the public IPv6 service");
    let addr = SocketAddr::from((PUBLIC_IPV6, NODEPORT_HTTP_REMAP_PORT));
    let addr_text = addr.to_string();
    assert!(
        wait_until(
            Duration::from_secs(60),
            Duration::from_millis(100),
            || async {
                http_get(&addr_text)
                    .await
                    .is_ok_and(|reply| reply.contains(NODEPORT_RESPONSE))
            }
        )
        .await,
        "the publisher should reach the IPv6 backend before testing the external route"
    );

    let [_vxlan, _bridge, _host_peer, host_access] = privileged_network_interfaces(network.id);
    let firewall = Connection::<Nftables>::new().expect("open the IPv6 publisher firewall");
    let forward = Chain::new(FIREWALL_TABLE, FORWARD_CHAIN)
        .expect("name the IPv6 forwarding chain")
        .family(Family::Ip6)
        .base(BaseChain::filter(FilterHook::Forward, Priority::Filter));
    let drop_reply = Rule::new(FIREWALL_TABLE, FORWARD_CHAIN)
        .family(Family::Ip6)
        .match_iif(&host_access)
        .match_oif(UPLINK)
        .counter()
        .drop();
    firewall
        .transaction()
        .add_table(FIREWALL_TABLE, Family::Ip6)
        .add_chain(forward)
        .add_rule(drop_reply)
        .commit(&firewall)
        .await
        .expect("drop IPv6 forwarding from the host-access interface to the uplink");

    let reply = get_from_external_client(&client, CLIENT_IPV6.into(), addr)
        .expect("route the IPv6 reply and resolve the client neighbor");
    assert!(
        reply.contains(NODEPORT_RESPONSE),
        "unexpected IPv6 reply: {reply}"
    );

    assert_forwarding_setting_controls_readiness(
        &node,
        service_id,
        &host_access,
        &client,
        CLIENT_IPV6.into(),
        addr,
    )
    .await;

    remove_service_via_rpc(&node.clients.cluster.services, service_id).await;
    delete_privileged_network(&node, network.id).await;
});

// Verify that an admitted UDP client receives its datagram while unrelated traffic is dropped.
local_test!(nodeport_external_udp_reply_survives_forwarding_drop, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::nodeport_external_udp_reply_survives_forwarding_drop",
            TEST_CHILD,
        );
        return;
    }

    isolate_publisher()
        .await
        .expect("isolate the UDP publisher");
    let client = connect_external_client()
        .await
        .expect("connect the UDP client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_nodeport_network(
        &node,
        privileged_test_network(
            "nodeport-forwarding-udp",
            "NodePort UDP forwarding test network",
            &privileged_test_subnet(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await;

    let mut template = privileged_nodeport_udp_task_template(
        network.id,
        "echo",
        NODEPORT_UDP_PORT,
        NODEPORT_UDP_PORT,
    );
    template.public_source_cidrs = vec![format!("{CLIENT_IP}/32")];
    let service_id = node
        .controllers
        .services
        .submit_deployment(
            Uuid::new_v4(),
            "nodeport-forwarding-udp",
            "NodePort UDP forwarding test",
            vec![template],
        )
        .await
        .expect("deploy the public UDP echo service");

    let addr = SocketAddr::from((PUBLIC_IP, NODEPORT_UDP_PORT));
    let addr_text = addr.to_string();
    let external = client
        .run(|| -> io::Result<UdpSocket> {
            let socket = UdpSocket::bind((CLIENT_IP, 0))?;
            socket.connect(addr)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })
        .expect("enter the external UDP client namespace")
        .expect("bind the external UDP client");
    let external = tokio::net::UdpSocket::from_std(external).expect("poll the client socket");

    // The echo command connects to the first peer. Keep the same client socket when the
    // rule goes in, so the backend is ready to answer the next datagram.
    let first_payload = b"UDP reply before installing the drop";
    let backend_ready = wait_until(
        Duration::from_secs(60),
        Duration::from_millis(100),
        || async {
            udp_echo_with_socket(&external, &addr_text, first_payload)
                .await
                .is_ok_and(|reply| reply == first_payload)
        },
    )
    .await;
    if !backend_ready {
        let status = node.controllers.networks.nodeport_manager().status().await;
        let last_probe = udp_echo_with_socket(&external, &addr_text, first_payload).await;
        panic!("UDP backend should answer the client. NodePort {status:?}. Probe {last_probe:?}");
    }

    let [_vxlan, _bridge, host_peer, host_access] = privileged_network_interfaces(network.id);
    let firewall = Connection::<Nftables>::new().expect("open the publisher firewall");
    let selector = NodePortSelector::new(NODEPORT_UDP_PORT, NodePortProtocol::Udp);
    install_forwarding_drops(&firewall, &host_access, selector)
        .await
        .expect("drop UDP replies that reach FORWARD");
    let route = Connection::<Route>::new().expect("open the publisher route socket");
    send_forwarding_control(&route, &host_peer, &host_access)
        .await
        .expect("send a packet that should still reach FORWARD");

    let payload = b"UDP reply under a forwarding drop";
    let reply = udp_echo_with_socket(&external, &addr_text, payload)
        .await
        .expect("receive the echo while the forwarding drop is active");

    assert_eq!(
        reply, payload,
        "the external client should receive its original datagram"
    );
    assert_only_control_reached_forwarding(&firewall).await;

    remove_service_via_rpc(&node.clients.cluster.services, service_id).await;
    delete_privileged_network(&node, network.id).await;
});

// A deploy can tighten the TCP source rule while asking for a UDP socket that does not fit.
local_test!(nodeport_applies_source_rule_at_socket_capacity, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::nodeport_applies_source_rule_at_socket_capacity",
            TEST_CHILD,
        );
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("connect the client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |config| {
        config.vip_capacity = Some(1);
    })
    .await;
    let service_name = "nodeport-source-rule-at-capacity";
    let network = create_nodeport_network(
        &node,
        privileged_test_network(
            service_name,
            "NodePort source rule update at socket capacity",
            &privileged_test_subnet(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await;

    let mut template = privileged_nodeport_task_template(
        network.id,
        "echo",
        NODEPORT_RESPONSE,
        NODEPORT_HTTP_PORT,
        NODEPORT_HTTP_REMAP_PORT,
    );
    let retained_range = format!("{SECOND_ALLOWED_IP}/30");
    let mut ranges: Vec<_> = (0..96)
        .map(|host| format!("198.51.100.{}/32", host * 2))
        .collect();
    ranges.push(format!("{CLIENT_IP}/32"));
    ranges.push(retained_range.clone());
    template.public_source_cidrs = ranges;

    let services = &node.controllers.services;
    let service_id = services
        .submit_deployment(
            Uuid::new_v4(),
            service_name,
            service_name,
            vec![template.clone()],
        )
        .await
        .expect("deploy a TCP service that uses the only public socket slot");

    assert!(
        wait_for_service_status(
            services,
            service_id,
            ServiceStatus::Running,
            Duration::from_secs(60)
        )
        .await,
        "the first deployment should reach running before redeploy"
    );
    assert!(
        wait_until(
            Duration::from_secs(30),
            Duration::from_millis(100),
            || async {
                !ingress_endpoints(&node, service_id, true)
                    .await
                    .expect("read ready endpoints for the first deployment")
                    .is_empty()
            }
        )
        .await,
        "the original TCP socket should become ready"
    );

    let ready = ingress_endpoints(&node, service_id, true)
        .await
        .expect("read the installed source ranges");
    let [tcp] = ready.as_slice() else {
        panic!("one TCP socket should publish the large rule: {ready:?}");
    };
    let applied = tcp
        .applied_source_cidrs
        .as_ref()
        .expect("read the confirmed grant");
    assert_eq!(applied.len(), 98, "keep all nonadjacent source ranges");

    let address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_REMAP_PORT));
    let reply = get_from_external_client(&client, CLIENT_IP.into(), address)
        .expect("the client should reach the backend before its range is removed");
    assert!(
        reply.contains(NODEPORT_RESPONSE),
        "unexpected reply: {reply}"
    );

    template.public_source_cidrs = vec![retained_range.clone()];
    template.public_protocol = Some(ServicePortProtocol::TcpUdp);
    let new_manifest_id = Uuid::new_v4();
    services
        .submit_deployment(
            new_manifest_id,
            service_name,
            service_name,
            vec![template.clone()],
        )
        .await
        .expect("remove the first client range and request a second public socket");

    // The UDP error confirms the publisher has considered both sockets before we
    // check the rule it installed for TCP.
    let udp_rejected = wait_until(
        Duration::from_secs(60),
        Duration::from_millis(100),
        || async {
            ingress_endpoints(&node, service_id, false)
                .await
                .expect("read the updated TCP and UDP publication results")
                .iter()
                .any(|endpoint| {
                    endpoint.protocol == "udp"
                        && !endpoint.ready
                        && endpoint.applied_source_cidrs.is_none()
                        && endpoint
                            .detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains("VIP capacity exceeded"))
                })
        },
    )
    .await;
    assert!(
        udp_rejected,
        "UDP should report the socket limit: {:?}",
        ingress_endpoints(&node, service_id, false).await
    );

    let ready = ingress_endpoints(&node, service_id, true)
        .await
        .expect("read the ready socket after the capacity rejection");
    let [tcp] = ready.as_slice() else {
        panic!("TCP should stay ready when UDP exceeds capacity: {ready:?}");
    };
    assert_eq!(tcp.protocol, "tcp", "only TCP should remain ready");
    assert_eq!(
        tcp.applied_manifest_id,
        Some(new_manifest_id),
        "the TCP report should name the manifest that removed the client range"
    );
    assert_eq!(
        tcp.applied_source_cidrs,
        Some(vec![retained_range]),
        "TCP should report only the remaining source range"
    );

    let nodeport = node.controllers.networks.nodeport_manager();
    let before = nodeport
        .status()
        .await
        .flow_diagnostics
        .expect("read source policy drops");
    let denied = get_from_external_client(&client, CLIENT_IP.into(), address)
        .expect_err("the removed client range should no longer reach the backend");
    assert_eq!(
        denied.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut),
        "the denied request should time out: {denied:#}"
    );
    let after = nodeport
        .status()
        .await
        .flow_diagnostics
        .expect("read source policy drops after the request");
    assert!(
        after.source_policy_drops > before.source_policy_drops,
        "the new TCP rule should count the denied request"
    );
    assert_eq!(
        after.flow_creates, before.flow_creates,
        "the denied request should not create a flow"
    );

    let reply = get_from_external_client(&client, SECOND_ALLOWED_IP.into(), address)
        .expect("the client in the retained range should still reach the backend");
    assert!(
        reply.contains(NODEPORT_RESPONSE),
        "unexpected reply: {reply}"
    );

    // The TCP socket can serve the new rule before the rollout finishes.
    // Wait for the service to accept another deployment before testing it.
    assert!(
        wait_for_service_status(
            services,
            service_id,
            ServiceStatus::Running,
            Duration::from_secs(60),
        )
        .await,
        "the second deployment should finish before testing the prefix budget"
    );

    fill_source_prefix_map().expect("use up the shared source policy budget");

    // The failed update releases one old prefix. Keep the replacement at two
    // prefixes so a retry still cannot fit after the old grant is revoked.
    template.public_protocol = Some(ServicePortProtocol::Tcp);
    template.public_source_cidrs = vec!["192.0.2.5/32".to_owned(), "192.0.2.7/32".to_owned()];
    services
        .submit_deployment(Uuid::new_v4(), service_name, service_name, vec![template])
        .await
        .expect("request a rule that excludes the previously admitted client");

    let policy_rejected = wait_until(
        Duration::from_secs(30),
        Duration::from_millis(100),
        || async {
            ingress_endpoints(&node, service_id, false)
                .await
                .expect("read the source budget failure")
                .iter()
                .any(|endpoint| {
                    endpoint.protocol == "tcp"
                        && !endpoint.ready
                        && endpoint.applied_source_cidrs.is_none()
                        && endpoint.detail.as_deref().is_some_and(|detail| {
                            detail.contains("NodePort source policy budget is full")
                        })
                })
        },
    )
    .await;
    assert!(
        policy_rejected,
        "the publisher should report that the replacement cannot fit: {:?}",
        ingress_endpoints(&node, service_id, false).await
    );

    let denied = get_from_external_client(&client, SECOND_ALLOWED_IP.into(), address)
        .expect_err("a failed update must revoke the old grant");
    assert_eq!(
        denied.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut),
        "the previously admitted client should time out: {denied:#}"
    );

    remove_service_via_rpc(&node.clients.cluster.services, service_id).await;
    delete_privileged_network(&node, network.id).await;
});

/// Fill the publisher's trie under a generation that no public socket selects.
fn fill_source_prefix_map() -> anyhow::Result<()> {
    const FIXTURE_GENERATION: u32 = u32::MAX;
    let path = format!("/sys/fs/bpf/mantissa/nodeport/{SOURCE_PREFIXES_MAP}");
    let map = MapData::from_pin(&path)?;
    let capacity = map.info()?.max_entries();
    let mut prefixes = LpmTrie::<_, SourcePrefix, u8>::try_from(Map::LpmTrie(map))?;

    for index in 0..capacity {
        let address = Ipv6Addr::from(u128::from(index));
        let bytes = source_prefix(FIXTURE_GENERATION, 6, &address.octets());
        let key = Key::new(SOURCE_RULE_BITS + 128, bytes);
        match prefixes.insert(&key, 1, 0) {
            Ok(()) => {}
            Err(MapError::SyscallError(error))
                if error.io_error.raw_os_error() == Some(libc::ENOSPC) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error).context("fill the source prefix trie"),
        }
    }

    bail!("expected the installed rule to occupy space in the trie")
}

// A node admitted by a surviving peer must be able to publish on an overlay created
// after both donors stopped. Use the same names again to exercise durable address history.
local_test!(
    nodeport_publishes_and_recreates_an_overlay_after_its_donors_stop,
    {
        if privileged_nodeport_artifact_dir().is_none() {
            return;
        }

        if std::env::var_os(TEST_CHILD).is_none() {
            run_isolated_privileged_test(
                "forwarding::nodeport_publishes_and_recreates_an_overlay_after_its_donors_stop",
                TEST_CHILD,
            );
            return;
        }
        isolate_publisher()
            .await
            .expect("isolate the publisher from the host network");
        let _client = connect_external_client()
            .await
            .expect("give the overlay a non-loopback underlay");
        let Some(_config) = crate::enable_forwarding() else {
            return;
        };
        let initial = create_privileged_node().await;
        let survivor = create_privileged_node().await;
        join_publisher(&survivor, &initial).await;
        initial
            .shutdown()
            .await
            .expect("stop the initial node before the next admission");

        let node = create_privileged_node().await;
        join_publisher(&node, &survivor).await;
        survivor
            .shutdown()
            .await
            .expect("stop the remaining donor before creating the overlay");

        let name = format!("nodeport-{}", Uuid::new_v4());
        let mut previous = None;
        for response in ["first deployment", "second deployment"] {
            let network = crate::create_default_nodeport_network(&node, &name)
                .await
                .expect("create the named overlay with default addressing");
            let service = crate::deploy_privileged_nodeport_service(
                &node.controllers.services,
                "survivor",
                network,
                response,
                NODEPORT_HTTP_PORT,
                NODEPORT_HTTP_PORT,
            )
            .await
            .expect("deploy the service while both donors are offline");
            let endpoint = format!("127.0.0.1:{NODEPORT_HTTP_PORT}");
            assert!(
                wait_until(Duration::from_secs(120), Duration::from_millis(100), || {
                    crate::serves(&endpoint, response)
                })
                .await,
                "{response} should answer through the surviving publisher's public socket. Service {:?}, local network {:?}, NodePort {:?}",
                node.registries
                    .services
                    .get(service)
                    .map(|service| service.map(|spec| (spec.status(), spec.status_detail))),
                node.registries.networks.get_spec(network),
                node.controllers.networks.nodeport_manager().status().await
            );

            let address = crate::active_source_address(&node, network)
                .await
                .expect("inspect the address that just carried traffic");
            if let Some(old) = previous {
                assert_ne!(
                    old, address,
                    "a recreated overlay must keep the previous connection's source address reserved"
                );
            }
            previous = Some(address);

            remove_service_via_rpc(&node.clients.cluster.services, service).await;
            assert!(
                wait_until(
                    Duration::from_secs(60),
                    Duration::from_millis(100),
                    || async {
                        node.registries
                            .networks
                            .attachment_count(network)
                            .is_ok_and(|count| count == 0)
                    }
                )
                .await,
                "service deletion should release every workload attachment"
            );
            let mut delete = node.clients.cluster.networks.delete_request();
            delete.get().init_ids(1).set(0, network.as_bytes());
            delete
                .send()
                .promise
                .await
                .expect("delete the empty overlay through the public API");
            let private_link = mantissa::network::snat::bridge_interface(network);
            assert!(
                wait_until(
                    Duration::from_secs(30),
                    Duration::from_millis(100),
                    || async {
                        !std::path::Path::new("/sys/class/net")
                            .join(&private_link)
                            .exists()
                            && node
                                .registries
                                .networks
                                .list_peer_states(Some(network))
                                .is_ok_and(|peers| peers.is_empty())
                    }
                )
                .await,
                "network deletion must remove the private link and the peer state before recreation"
            );
        }
    }
);

/// Admit a publisher through the real join protocol before simulating loss of its donor.
async fn join_publisher(node: &HeadlessNode, anchor: &HeadlessNode) {
    let token = anchor
        .current_join_token()
        .await
        .expect("read the donor's join token");
    node.join_anchor_addr(&anchor.client_addr(), &token)
        .await
        .expect("join the surviving publisher");
}

#[path = "ownership.rs"]
mod ownership;
