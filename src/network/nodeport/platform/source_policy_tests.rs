use super::*;
use aya::maps::{HashMap as BpfHashMap, HashOfMaps, SockHash};
use aya::programs::{TestRun, TestRunOptions};
use etherparse::PacketBuilder;
use source_policies::{SourcePrefixMap, build_source_rule};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

/// Check the reply hook counts a revoked rule while the port is held, then leaves the
/// traffic alone when a host socket takes the port.
#[tokio::test]
async fn nodeport_reply_counts_one_drop_after_source_rule_is_removed() {
    if std::env::var_os("MANTISSA_RUN_NETWORKING_TESTS").is_none() {
        return;
    }

    const PROGRAM: &str = "nodeport_tc_egress";
    const TC_ACT_SHOT: u32 = 2;
    const TC_ACT_OK: u32 = 0;

    // Use private pins so the classifier can run in the kernel without sharing live flow state.
    ensure_bpffs().expect("mount bpffs for the return classifier");
    let pins = tempfile::Builder::new()
        .prefix("nodeport-return-test-")
        .tempdir_in("/sys/fs/bpf")
        .expect("create a private pin directory");
    let object = BpfObjectResolver::new(None)
        .resolve(PROGRAM)
        .expect("find the return classifier built with the test");
    let mut loader = EbpfLoader::new();
    loader.default_map_pin_directory(pins.path());
    let mut bpf = load_bpf_object(&mut loader, &object).expect("load the return classifier");

    let public_ip = Ipv4Addr::new(192, 0, 2, 1);
    let client_ip = Ipv4Addr::new(192, 0, 2, 2);
    let vip = Ipv4Addr::new(10, 42, 0, 10);
    let host_access = Ipv4Addr::LOCALHOST;
    let public_port: u16 = 8443;
    let target_port: u16 = 8080;
    let udp = NodePortProtocol::Udp.number();
    let reservation = public_sockets::bind_reservation_socket(
        SocketAddr::from((host_access, 0)),
        NodePortProtocol::Udp,
    )
    .expect("hold a local source port for the fixture");
    let translated_port = reservation
        .local_addr()
        .expect("read the source bind")
        .as_socket()
        .expect("read the IP socket")
        .port();
    let reserved_key = public_sockets::socket_key(
        NodePortSelector::new(translated_port, NodePortProtocol::Udp),
        host_access.into(),
    );
    let mut sockets = SockHash::<_, _>::try_from(
        bpf.take_map(SOCKET_MAP_NAME)
            .expect("find source socket reservations"),
    )
    .expect("open source socket reservations");
    sockets
        .insert(reserved_key, reservation.as_fd(), 0)
        .expect("register the bound source port");

    let reverse_key = Flow4 {
        src: u32::from_ne_bytes(vip.octets()),
        dst: u32::from_ne_bytes(host_access.octets()),
        src_port: target_port.to_be(),
        dst_port: translated_port.to_be(),
        proto: udp,
        ..Flow4::default()
    };
    let reverse_entry = NodePortNat {
        node_ip: u32::from_ne_bytes(public_ip.octets()),
        node_port: public_port.to_be(),
        client_ip: u32::from_ne_bytes(client_ip.octets()),
        conntrack: ConntrackMetadata {
            protocol: udp,
            ..ConntrackMetadata::default()
        },
        ..NodePortNat::default()
    };
    let mut reverse_flows = BpfHashMap::<_, Flow4, NodePortNat>::try_from(
        bpf.take_map(IPV4_MAPS.reverse_map)
            .expect("find IPv4 reverse flows"),
    )
    .expect("open IPv4 reverse flows");
    reverse_flows
        .insert(reverse_key, reverse_entry, 0)
        .expect("cache a translated UDP flow for the reply");

    let socket = public_sockets::socket_key(
        NodePortSelector::new(public_port, NodePortProtocol::Udp),
        public_ip.into(),
    );
    let mut rules = HashOfMaps::<_, _, SourcePrefixMap>::try_from(
        bpf.take_map(SOURCE_POLICY_MAP_NAME)
            .expect("find the source rule map"),
    )
    .expect("open the source rule map");
    let (rule, _) = build_source_rule(public_ip.into(), &[format!("{client_ip}/32")])
        .expect("build a rule that admits the reply");
    rules.insert(socket, &rule, 0).expect("install the rule");

    let events = PerCpuArray::<_, u64>::try_from(
        bpf.take_map("NODEPORT_TC_FLOW_EVENTS")
            .expect("find the flow counters"),
    )
    .expect("open the flow counters");
    let policy_drops = || {
        events
            .get(&flow_events::SOURCE_POLICY_DROP, 0)
            .expect("read per-CPU source policy drops")
            .iter()
            .sum::<u64>()
    };

    let backend_mac = [2, 0, 0, 0, 0, 1];
    let host_access_mac = [2, 0, 0, 0, 0, 2];
    let reply = PacketBuilder::ethernet2(backend_mac, host_access_mac)
        .ipv4(vip.octets(), host_access.octets(), 64)
        .udp(target_port, translated_port);
    let payload = b"backend reply";
    let mut frame = Vec::with_capacity(reply.size(payload.len()));
    reply
        .write(&mut frame, payload)
        .expect("encode the backend reply");

    let program: &mut SchedClassifier = bpf
        .program_mut(PROGRAM)
        .expect("find the return classifier")
        .try_into()
        .expect("read the return classifier");
    program.load().expect("verify the return classifier");
    let classify_reply = || {
        program
            .test_run(TestRunOptions {
                data_in: Some(&frame),
                ..Default::default()
            })
            .expect("classify one backend reply")
            .return_value
    };

    assert_eq!(
        classify_reply(),
        TC_ACT_SHOT,
        "a conntrack entry without matching port ownership must drop the reply"
    );
    assert_eq!(
        policy_drops(),
        0,
        "an ownership failure must leave the source policy counter at zero"
    );

    rules.remove(&socket).expect("revoke the client's access");

    assert_eq!(
        classify_reply(),
        TC_ACT_SHOT,
        "the cached flow must obey the current policy"
    );
    assert_eq!(policy_drops(), 1, "one denied reply must count once");

    drop(reservation);

    // Prove the kernel has released the reservation by binding a regular host socket to it.
    // The stale cache should leave this socket alone as soon as the new bind can succeed.
    let host_address = SocketAddr::from((host_access, translated_port));
    let _host_socket = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match UdpSocket::bind(host_address) {
                Ok(socket) => break socket,
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(err) => panic!("bind a host socket to {host_address}: {err}"),
            }
        }
    })
    .await
    .expect("the translated port should become available to a host socket");

    assert_eq!(
        classify_reply(),
        TC_ACT_OK,
        "the stale cache must leave traffic to the released port alone"
    );
    assert_eq!(
        policy_drops(),
        1,
        "a released source port must not count a source-policy drop"
    );
}
