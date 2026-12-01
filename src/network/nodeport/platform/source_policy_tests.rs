use super::*;
use aya::maps::{HashMap as BpfHashMap, HashOfMaps};
use aya::programs::{TestRun, TestRunOptions};
use etherparse::PacketBuilder;
use source_policies::{SourcePrefixMap, build_source_rule};
use std::net::Ipv4Addr;

/// Check the private reply hook counts each packet denied by the current source rule.
#[tokio::test]
async fn nodeport_reply_counts_one_drop_after_source_rule_is_removed() {
    if std::env::var_os("MANTISSA_RUN_NETWORKING_TESTS").is_none() {
        return;
    }

    const PROGRAM: &str = "nodeport_tc_egress";
    const TC_ACT_SHOT: u32 = 2;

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
    let backend_ip = Ipv4Addr::new(10, 42, 0, 10);
    let source_ip = Ipv4Addr::new(10, 42, 0, 192);
    let public_port: u16 = 8443;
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

    let reverse_key = Flow4 {
        src: u32::from_ne_bytes(backend_ip.octets()),
        dst: u32::from_ne_bytes(source_ip.octets()),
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
}
