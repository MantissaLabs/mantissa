use super::{
    NODEPORT_HTTP_PORT, NODEPORT_HTTP_REMAP_PORT, NODEPORT_RESPONSE, http_get,
    privileged_nodeport_artifact_dir, privileged_nodeport_task_template, remove_service_via_rpc,
};
use crate::common;
use anyhow::Context;
use common::convergence::wait_until;
use common::privileged_networking::{
    PrivilegedTestGuard, add_interface_address, create_privileged_network, create_privileged_node,
    delete_interface_address, delete_privileged_network, privileged_network_interfaces,
    privileged_test_network, privileged_test_subnet, run_isolated_privileged_test,
};
use mantissa::config::NodePortSourceMode;
use mantissa::network::types::NetworkStatus;
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nlink::netlink::link::VethLink;
use nlink::netlink::namespace::Netns;
use nlink::netlink::nftables::{BaseChain, Chain, Family, FilterHook, Priority, Rule};
use nlink::netlink::{Connection, Nftables, Route};
use socket2::{Domain, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;
use uuid::Uuid;

const TEST_CHILD: &str = "MANTISSA_NODEPORT_FORWARDING_TEST_CHILD";
const UPLINK: &str = "np-uplink";
const CLIENT_LINK: &str = "np-client";
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const OTHER_CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const SECOND_ALLOWED_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
const SHARED_CLIENT_PORT: u16 = 40000;
const FIREWALL_TABLE: &str = "nodeport_test";
const FORWARD_CHAIN: &str = "forward";
const EXTERNAL_HTTP_TIMEOUT: Duration = Duration::from_secs(1);
const EPHEMERAL_PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// Isolate the publisher so forwarding and loopback changes cannot affect other tests.
async fn isolate_publisher() -> anyhow::Result<()> {
    unshare(CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS)?;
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

    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
    std::fs::write(EPHEMERAL_PORT_RANGE, "32768 60999")?;
    Connection::<Route>::new()?.set_link_up("lo").await?;
    Ok(())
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

/// Connect and read in the client namespace, where the public IP is reached through the veth.
fn get_from_external_client(
    client: &Netns,
    source: Ipv4Addr,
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
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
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
    write!(
        stream,
        "GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Match the restored TCP tuple so a counted drop proves the reply passed NodePort translation.
async fn install_reply_drop(
    firewall: &Connection<Nftables>,
    host_access: &str,
) -> anyhow::Result<()> {
    let forward = Chain::new(FIREWALL_TABLE, FORWARD_CHAIN)?
        .family(Family::Ip)
        .base(BaseChain::filter(FilterHook::Forward, Priority::Filter));
    let drop_reply = Rule::new(FIREWALL_TABLE, FORWARD_CHAIN)
        .family(Family::Ip)
        .match_iif(host_access)
        .match_oif(UPLINK)
        .match_saddr_v4(PUBLIC_IP, 32)
        .match_daddr_v4(CLIENT_IP, 32)
        .match_tcp_sport(NODEPORT_HTTP_REMAP_PORT)
        .counter()
        .drop();

    firewall
        .transaction()
        .add_table(FIREWALL_TABLE, Family::Ip)
        .add_chain(forward)
        .add_rule(drop_reply)
        .commit(firewall)
        .await?;
    Ok(())
}

// Reproduce the baseline timeout and distinguish a routed reply drop from an overlay failure.
local_test!(nodeport_baseline_external_reply_stops_at_forwarding_drop, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };

    // The namespace and mount changes must happen in a child, outside the other test runtimes.
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::nodeport_baseline_external_reply_stops_at_forwarding_drop",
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

    let _config = PrivilegedTestGuard::apply(|config| {
        config.network.wireguard.enabled = false;
        config.network.wireguard.manage_firewall = false;
        config.network.bpf.attach = true;
        artifacts.apply_to(config);
        config.network.nodeport.enabled = true;
        config.network.nodeport.iface = Some(UPLINK.to_string());
        config.network.nodeport.ip = Some(PUBLIC_IP.to_string());
        config.network.nodeport.source_mode = NodePortSourceMode::SnatHostAccess;
        config.network.advertise_addr = Some("127.0.0.1:6578".to_string());
    });
    let node = create_privileged_node().await;
    let network = create_privileged_network(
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
    let mut request = node.clients.cluster.ingress.endpoints_request();
    {
        let mut filter = request.get().init_filter();
        filter.set_service(service_id.to_string());
        filter.set_ready_only(true);
    }
    let response = request
        .send()
        .promise
        .await
        .expect("read ready ingress endpoints");
    let endpoints = response
        .get()
        .expect("decode response")
        .get_endpoints()
        .expect("read endpoint rows");
    assert_eq!(
        endpoints.len(),
        1,
        "the service should expose one ready endpoint"
    );
    let endpoint = mantissa_client::ingress::IngressEndpoint::from_reader(endpoints.get(0))
        .expect("decode the published endpoint");

    assert_eq!(endpoint.applied_manifest_id, Some(service.manifest_id));
    assert_eq!(endpoint.generation, service.service_epoch);
    assert_eq!(
        endpoint.applied_source_cidrs,
        Some(vec![allowed_source, second_source])
    );

    let open_reply = get_from_external_client(&client, CLIENT_IP, addr)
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
    let denied = get_from_external_client(&client, OTHER_CLIENT_IP, addr)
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

    let [_vxlan, _bridge, _host_peer, host_access] = privileged_network_interfaces(network.id);
    let firewall = Connection::<Nftables>::new().expect("open publisher firewall");
    install_reply_drop(&firewall, &host_access)
        .await
        .expect("install the controlled forwarding drop");

    let blocked_reply = get_from_external_client(&client, CLIENT_IP, addr);
    let local_reply = http_get(&addr_text).await;
    let rules = firewall
        .list_rules(FIREWALL_TABLE, Family::Ip)
        .await
        .expect("read the reply rule counter");
    let [reply_rule] = rules.as_slice() else {
        panic!("expected one forwarding rule, found {}", rules.len());
    };
    let dropped_packets = reply_rule
        .counter()
        .expect("reply rule should have a counter")
        .0;

    let local_reply = local_reply.expect("the publisher should still reach the backend");
    assert!(
        local_reply.contains(NODEPORT_RESPONSE),
        "unexpected local reply: {local_reply}"
    );
    let external_error = blocked_reply.expect_err("the baseline external request should time out");
    assert_eq!(
        external_error
            .downcast_ref::<io::Error>()
            .map(io::Error::kind),
        Some(io::ErrorKind::TimedOut),
        "unexpected external error: {external_error:#}"
    );
    assert!(
        dropped_packets > 0,
        "the restored reply should reach the forwarding drop rule"
    );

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
