use super::*;
use crate::network::nodeport::flow_keys::{ClientFlow, FlowProbe, PROBE_REQUEST, TranslatedPort};
use crate::network::nodeport::flow_tests::{claim, policy_manifest};
use crate::network::nodeport::socket_key::NodePortSocketKey;
use aya::maps::{HashMap as BpfHashMap, SockHash};
use aya::programs::{TestRun, TestRunOptions};
use etherparse::PacketBuilder;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// A live reply must obey the current source rule. Check that removing its rule
/// counts one policy drop, while an unowned reply counts only as a miss.
#[tokio::test]
async fn nodeport_reply_counts_one_drop_after_source_rule_is_removed() {
    if !crate::network::privileged_networking_enabled("NodePort reply source policy") {
        return;
    }

    const PROGRAM: &str = "nodeport_tc_egress";
    const TC_ACT_SHOT: u32 = 2;
    const PROBE: &str = "nodeport_flow_probe";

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
    for name in [FLOW_CLIENTS_MAP, FLOW_PORTS_MAP] {
        loader.map_pin_path(name, pins.path().join(name));
    }
    let mut bpf = load_bpf_object(&mut loader, &object).expect("load the return classifier");

    let public_ip = Ipv4Addr::LOCALHOST;
    let client_ip = Ipv4Addr::new(192, 0, 2, 2);
    let backend_ip = Ipv4Addr::new(10, 42, 0, 10);
    let source_ip = Ipv4Addr::new(10, 42, 0, 192);
    let reservation = std::net::UdpSocket::bind((public_ip, 0)).expect("hold a public UDP port");
    let public_port = reservation
        .local_addr()
        .expect("read the reserved address")
        .port();
    let target_port: u16 = 8080;
    let translated_port: u16 = 40_000;
    let udp = NodePortProtocol::Udp.number();

    let loopback = ifindex("lo").expect("read the fixture's loopback index");
    let private_mac = [2, 0, 0, 0, 0, 3];
    let reply_path = ReplyPath {
        host_ifindex: loopback,
        host_mac: [2, 0, 0, 0, 0, 2],
        private_mac,
    };
    let mut paths = BpfHashMap::<_, u32, ReplyPath>::try_from(
        bpf.take_map(REPLY_PATHS)
            .expect("find the private return paths"),
    )
    .expect("open the private return paths");
    paths
        .insert(loopback, reply_path, 0)
        .expect("publish a test-run reply path");

    let publication_id = 1;
    let selector = NodePortSelector::new(public_port, NodePortProtocol::Udp);
    let mut publications = BpfHashMap::<_, NodePortKey, NodePortEntry>::try_from(
        bpf.take_map(IPV4_VIP_MAP)
            .expect("find the public selector map"),
    )
    .expect("open the public selector map");
    publications
        .insert(
            selector.map_key(),
            NodePortEntry {
                publication_id,
                target_port: target_port.to_be(),
                overlay_ifindex: loopback,
                node_ip: u32::from_ne_bytes(public_ip.octets()),
                ..NodePortEntry::default()
            },
            0,
        )
        .expect("program the public address and port");

    let socket = public_sockets::socket_key(selector, public_ip.into());
    let mut sockets = SockHash::<_, NodePortSocketKey>::try_from(
        bpf.take_map(SOCKET_MAP_NAME)
            .expect("find the public socket map"),
    )
    .expect("open the public socket map");
    sockets
        .insert(socket, reservation.as_fd(), 0)
        .expect("record the public reservation");

    let mut policies = SourcePolicies::open(&mut bpf).expect("open the source rules");
    let rule = policies
        .stage(
            socket,
            &policy_manifest(Arc::from([format!("{client_ip}/32")])),
        )
        .expect("stage a rule that admits the reply")
        .expect("the rule contains an IPv4 prefix");
    policies.publish(socket, rule).expect("install the rule");

    let events = PerCpuArray::<_, u64>::try_from(
        bpf.take_map(flow_events::MAP_NAME)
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
    let reply = PacketBuilder::ethernet2(backend_mac, private_mac)
        .ipv4(backend_ip.octets(), source_ip.octets(), 64)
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
        "a reply without a live flow must be dropped"
    );
    assert_eq!(
        policy_drops(),
        0,
        "an ownership failure must leave the source policy counter at zero"
    );

    // Seed a live assignment through the same map insertions as a real request.
    let probe_object = BpfObjectResolver::new(None)
        .resolve(PROBE)
        .expect("find the flow probe");
    let mut probe = load_bpf_object(&mut loader, &probe_object).expect("share the ownership maps");
    let probe_program: &mut SchedClassifier = probe
        .program_mut(PROBE)
        .expect("find the claim program")
        .try_into()
        .expect("open the claim program");
    probe_program.load().expect("verify the claim program");
    let attempt = FlowProbe {
        client: ClientFlow {
            client_ip: source_policies::source_address(client_ip.into()),
            publication_id,
            client_port: 40_123_u16.to_be(),
            origin: 0,
            padding: [0; 5],
        },
        port: TranslatedPort {
            backend_ip: source_policies::source_address(backend_ip.into()),
            source_ip: source_policies::source_address(source_ip.into()),
            overlay_ifindex: loopback,
            source_port: translated_port.to_be(),
            target_port: target_port.to_be(),
            protocol: udp,
            family: 4,
            padding: [0; 2],
        },
        operation: PROBE_REQUEST,
        now_ns: flow_reclaim::monotonic_ns().expect("read the kernel clock"),
        idle_ns: 30_000_000_000,
        reuse_delay_ns: 0,
        public_port: public_port.to_be(),
        reverse: 0,
        padding: 0,
        tcp: Default::default(),
        tail_padding: [0; 4],
    };
    assert_eq!(
        claim(probe_program, attempt),
        translated_port,
        "the backend reply must have a live owner before removing the source rule"
    );

    policies.clear(socket).expect("revoke the client's access");

    assert_eq!(
        classify_reply(),
        TC_ACT_SHOT,
        "the live flow must obey the current policy"
    );
    assert_eq!(policy_drops(), 1, "one denied reply must count once");
}
