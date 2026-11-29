use aya::Pod;
use aya::maps::{HashOfMaps, LpmTrie, MapData, lpm_trie};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, EbpfLoader};
use mantissa_net::source_cidrs::intersect_source_cidrs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Barrier;

use crate::network::embedded_bpf::{BpfObject, BpfObjectResolver};

#[path = "../../../crates/mantissa-ebpf/src/nodeport_flow_keys.rs"]
mod keys;

#[path = "../../../crates/mantissa-ebpf/src/nodeport_socket_key.rs"]
mod nodeport_socket_key;
#[path = "../../../crates/mantissa-ebpf/src/nodeport_source_keys.rs"]
mod nodeport_source_keys;

use keys::{ClientFlow, FlowProbe, PROBE_RECLAIM, PROBE_REPLY, PROBE_REQUEST, TranslatedPort};
use nodeport_socket_key::NodePortSocketKey;
use nodeport_source_keys::{SOURCE_POLICY_PREFIX_CAPACITY, SourcePolicyProbe};

const PROBE: &str = "nodeport_flow_probe";
const ETHERNET_HEADER_LEN: usize = 14;
const EXPERIMENTAL_ETHERTYPE: u16 = 0x88b5;
const FRAME_LEN: usize = ETHERNET_HEADER_LEN + size_of::<FlowProbe>();
const EXTERNAL: u8 = 1;
const LOOPBACK: u8 = 2;

// The public socket key contains integer fields with no padding in its shared C layout.
unsafe impl Pod for NodePortSocketKey {}

type SourcePrefixMap = LpmTrie<MapData, [u8; 16], u8>;

/// Load isolated maps so the kernel tests cannot change live NodePort state.
fn load_probe(client_capacity: u32) -> Option<Ebpf> {
    if std::env::var_os("MANTISSA_RUN_NETWORKING_TESTS").is_none() {
        eprintln!("set MANTISSA_RUN_NETWORKING_TESTS=1 to exercise NodePort flow maps");
        return None;
    }

    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "loading the flow classifier requires root"
    );
    let object = BpfObjectResolver::new(None).resolve(PROBE).unwrap();
    let BpfObject::Embedded { bytes, .. } = object else {
        panic!("expected the flow classifier built with this test binary");
    };
    let mut bpf = EbpfLoader::new()
        .map_max_entries("FLOW_CLIENTS", client_capacity)
        .load(bytes)
        .expect("create private NodePort flow maps");
    let program: &mut SchedClassifier = bpf.program_mut(PROBE).unwrap().try_into().unwrap();
    program.load().expect("verify the NodePort flow classifier");
    Some(bpf)
}

/// Get the loaded classifier while its maps remain owned by the fixture.
fn classifier(bpf: &Ebpf) -> &SchedClassifier {
    bpf.program(PROBE).unwrap().try_into().unwrap()
}

/// Create requests for one overlay with two VIPs sharing a backend port.
fn request(client: &str, vip: &str, publication_id: u64, source_port: u16) -> FlowProbe {
    let client = client.parse::<IpAddr>().unwrap();
    let vip = vip.parse::<IpAddr>().unwrap();
    assert_eq!(client.is_ipv4(), vip.is_ipv4());

    FlowProbe {
        client: ClientFlow {
            client_ip: address_bytes(client),
            publication_id,
            client_port: 40000,
            origin: EXTERNAL,
            padding: [0; 5],
        },
        port: TranslatedPort {
            overlay_ifindex: 42,
            source_port,
            target_port: 8080,
            protocol: super::NODEPORT_PROTO_UDP,
            family: if client.is_ipv4() { 4 } else { 6 },
            padding: [0; 2],
        },
        vip: address_bytes(vip),
        operation: PROBE_REQUEST,
        now_ns: 100,
        idle_ns: 100,
        reuse_delay_ns: 50,
    }
}

/// Store each address in a fixed-width key while the port key carries its family.
fn address_bytes(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
        IpAddr::V6(address) => address.octets(),
    }
}

/// Pass the fixture through the same BPF syscall used to run a packet classifier in a test.
fn run(program: &SchedClassifier, probe: FlowProbe) -> (u32, [u8; FRAME_LEN]) {
    let mut frame = [0; FRAME_LEN];
    frame[12..ETHERNET_HEADER_LEN].copy_from_slice(&EXPERIMENTAL_ETHERTYPE.to_be_bytes());

    // The shared C layout uses integer fields and explicitly initializes all padding.
    let payload = unsafe {
        std::slice::from_raw_parts((&raw const probe).cast::<u8>(), size_of::<FlowProbe>())
    };
    frame[ETHERNET_HEADER_LEN..].copy_from_slice(payload);

    let mut output = [0; FRAME_LEN];
    let result = program
        .test_run(TestRunOptions {
            data_in: Some(&frame),
            data_out: Some(&mut output),
            ..Default::default()
        })
        .expect("execute the NodePort flow classifier");
    assert_eq!(result.data_size_out as usize, frame.len());
    (result.return_value, output)
}

/// Read the port assigned to the request. Zero means the classifier rejected the request.
fn claim(program: &SchedClassifier, probe: FlowProbe) -> u16 {
    let (matched, frame) = run(program, probe);
    if matched == 0 {
        return 0;
    }

    let port = &frame[ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + size_of::<u16>()];
    u16::from_ne_bytes(port.try_into().unwrap())
}

/// Return the original client only when the classifier restored a reply.
fn reply(program: &SchedClassifier, mut probe: FlowProbe) -> Option<ClientFlow> {
    probe.operation = PROBE_REPLY;
    let (matched, frame) = run(program, probe);
    if matched == 0 {
        return None;
    }

    // The classifier writes an initialized ClientFlow at the unaligned Ethernet payload offset.
    Some(unsafe {
        frame
            .as_ptr()
            .add(ETHERNET_HEADER_LEN)
            .cast::<ClientFlow>()
            .read_unaligned()
    })
}

/// Run the single reclaimer at a specific point in the port's lifetime.
fn reclaim(program: &SchedClassifier, mut probe: FlowProbe) -> bool {
    probe.operation = PROBE_RECLAIM;
    run(program, probe).0 == 1
}

/// Keep same-source-port clients and same-backend VIPs independent for both IP families.
#[test]
fn nodeport_flow_ports_belong_to_one_client_and_vip() {
    let Some(bpf) = load_probe(8) else {
        return;
    };
    let program = classifier(&bpf);

    for (first_client, second_client, first_vip, second_vip) in [
        ("192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2"),
        (
            "2001:db8::1",
            "2001:db8::2",
            "2001:db8:1::1",
            "2001:db8:1::2",
        ),
    ] {
        let first = request(first_client, first_vip, 1, 52001);
        let mut second = request(second_client, second_vip, 2, first.port.source_port);
        let mut local = first;
        local.client.origin = LOOPBACK;

        assert_eq!(claim(program, first), 52001, "first client must get a port");
        assert_eq!(
            claim(program, second),
            0,
            "a second VIP must use a different port"
        );
        assert_eq!(claim(program, local), 0, "loopback must have its own flow");
        assert_eq!(
            reply(program, second),
            None,
            "the wrong VIP cannot use the first port"
        );

        second.port.source_port = 52002;
        assert_eq!(
            claim(program, second),
            52002,
            "second client must get a free port"
        );
        assert_eq!(reply(program, second), Some(second.client));
        assert_eq!(reply(program, first), Some(first.client));
    }
}

/// Concurrent requests for one client keep the winning port, including on retransmit.
#[test]
fn nodeport_flow_concurrent_requests_keep_the_winner() {
    let Some(bpf) = load_probe(8) else {
        return;
    };
    let program = classifier(&bpf);
    let first = request("192.0.2.1", "198.51.100.1", 1, 52001);
    let mut second = first;
    second.port.source_port = 52002;
    let start = Barrier::new(2);

    let (first_port, second_port) = std::thread::scope(|scope| {
        let first_run = scope.spawn(|| {
            start.wait();
            claim(program, first)
        });
        start.wait();
        let second_port = claim(program, second);
        (first_run.join().unwrap(), second_port)
    });

    assert_ne!(first_port, 0, "one request must claim a usable port");
    assert_eq!(
        first_port, second_port,
        "both requests must use the same assignment"
    );
    assert_eq!(
        claim(program, second),
        first_port,
        "a retransmit must keep the assignment"
    );
    for candidate in [first, second] {
        let expected = (candidate.port.source_port == first_port).then_some(first.client);
        assert_eq!(
            reply(program, candidate),
            expected,
            "only the winning port accepts a reply"
        );
    }
}

/// Reject a partial insert and keep an expired live assignment reserved through the reuse delay.
#[test]
fn nodeport_flow_reclaim_preserves_live_and_quarantined_ports() {
    let Some(bpf) = load_probe(1) else {
        return;
    };
    let program = classifier(&bpf);
    let mut first = request("192.0.2.1", "198.51.100.1", 1, 52001);
    let mut second = request("192.0.2.2", "198.51.100.1", 1, 52002);

    assert_eq!(
        claim(program, first),
        52001,
        "fill the one-entry client map"
    );
    assert_eq!(
        claim(program, second),
        0,
        "a full client map cannot publish a port"
    );
    assert_eq!(
        reply(program, second),
        None,
        "an unpublished port cannot deliver replies"
    );
    assert!(
        reclaim(program, second),
        "no packet used the failed claim, so it can be freed now"
    );
    assert_eq!(
        reply(program, first),
        Some(first.client),
        "the failed insert must preserve the owner"
    );

    first.now_ns = 199;
    assert!(!reclaim(program, first), "the assignment is still live");
    first.now_ns = 200;
    assert_eq!(
        reply(program, first),
        None,
        "replies expire at the idle deadline"
    );
    assert!(!reclaim(program, first), "expiry starts the reuse delay");

    second.port = first.port;
    second.now_ns = 249;
    assert!(
        !reclaim(program, second),
        "the port is still reserved before the deadline"
    );
    assert_eq!(
        claim(program, second),
        0,
        "the next client must wait for the reuse delay"
    );

    second.now_ns = 250;
    assert!(
        reclaim(program, second),
        "the port can be freed at the deadline"
    );
    assert_eq!(
        claim(program, second),
        52001,
        "the next client can now reuse the port"
    );
    assert_eq!(
        reply(program, second),
        Some(second.client),
        "the reply must use the new owner"
    );
}

/// Fill a prefix map before the public socket points to it so packets see the complete rule.
fn source_rule(address: IpAddr, node_grant: &[&str], service_grant: &[&str]) -> SourcePrefixMap {
    const BPF_F_NO_PREALLOC: u32 = 1;
    let prefixes = intersect_source_cidrs(node_grant, service_grant, address)
        .expect("intersect the node and service grants");
    let mut rule = SourcePrefixMap::create(SOURCE_POLICY_PREFIX_CAPACITY as u32, BPF_F_NO_PREALLOC)
        .expect("create a detached source prefix map");
    for prefix in prefixes {
        let key = lpm_trie::Key::new(
            u32::from(prefix.prefix_len()),
            source_address(prefix.network()),
        );
        rule.insert(&key, 1, 0)
            .expect("add a prefix before publishing the rule");
    }

    rule
}

/// Match IPv4 prefixes from the first four bytes and let IPv6 use the entire address field.
fn source_address(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => {
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&address.octets());
            bytes
        }
        IpAddr::V6(address) => address.octets(),
    }
}

/// Ask the kernel whether the installed rule admits this client on the selected socket.
fn source_allowed(program: &SchedClassifier, socket: NodePortSocketKey, address: &str) -> bool {
    let probe = SourcePolicyProbe {
        socket,
        client_address: source_address(address.parse().expect("parse the probe address")),
    };
    let mut frame = [0; ETHERNET_HEADER_LEN + size_of::<SourcePolicyProbe>()];
    frame[12..ETHERNET_HEADER_LEN].copy_from_slice(&EXPERIMENTAL_ETHERTYPE.to_be_bytes());

    // Both fields use initialized bytes and the C layout has no padding between them.
    let payload = unsafe {
        std::slice::from_raw_parts(
            (&raw const probe).cast::<u8>(),
            size_of::<SourcePolicyProbe>(),
        )
    };
    frame[ETHERNET_HEADER_LEN..].copy_from_slice(payload);
    program
        .test_run(TestRunOptions {
            data_in: Some(&frame),
            ..Default::default()
        })
        .expect("execute the source policy classifier")
        .return_value
        == 1
}

/// Prove a staged rule is invisible until it replaces the installed rule for its own socket.
#[test]
fn nodeport_source_policy_replaces_one_socket_rule() {
    let Some(mut bpf) = load_probe(8) else {
        return;
    };
    let mut rules = HashOfMaps::<_, NodePortSocketKey, SourcePrefixMap>::try_from(
        bpf.take_map("NODEPORT_SOURCE_RULES")
            .expect("find the source rule map"),
    )
    .expect("open the source rule map");
    let program: &mut SchedClassifier = bpf
        .program_mut("nodeport_source_policy_probe")
        .expect("find the source policy classifier")
        .try_into()
        .expect("read the source policy classifier");
    program.load().expect("verify the source policy classifier");

    let public_v4 = Ipv4Addr::new(203, 0, 113, 5);
    let public_v6 = "2001:db8:30::5"
        .parse::<Ipv6Addr>()
        .expect("parse the public IPv6 address");
    let port = 8443u16.to_be();
    let ipv4_udp = NodePortSocketKey::ipv4(public_v4.octets(), port, super::NODEPORT_PROTO_UDP);
    let ipv4_tcp = NodePortSocketKey::ipv4(public_v4.octets(), port, super::NODEPORT_PROTO_TCP);
    let ipv6_udp = NodePortSocketKey::ipv6(public_v6.octets(), port, super::NODEPORT_PROTO_UDP);

    let first_client = "192.0.2.140";
    let second_client = "198.51.100.10";
    let ipv6_client = "2001:db8:20::10";
    assert!(
        !source_allowed(program, ipv4_udp, first_client),
        "an absent rule must deny access"
    );

    let original = source_rule(public_v4.into(), &["192.0.2.0/24"], &["192.0.2.128/25"]);
    let ipv6 = source_rule(public_v6.into(), &["2001:db8:20::/48"], &["::/0"]);
    rules
        .insert(ipv4_udp, &original, 0)
        .expect("publish the IPv4 UDP rule");
    rules
        .insert(ipv6_udp, &ipv6, 0)
        .expect("publish the IPv6 UDP rule");

    assert!(
        source_allowed(program, ipv4_udp, first_client),
        "both grants admit the first client"
    );
    assert!(
        !source_allowed(program, ipv4_udp, "192.0.2.10"),
        "the node grant alone cannot admit a client"
    );
    assert!(
        !source_allowed(program, ipv4_tcp, first_client),
        "TCP cannot borrow the UDP rule"
    );
    assert!(
        source_allowed(program, ipv6_udp, ipv6_client),
        "the IPv6 socket has its own rule"
    );

    let replacement = source_rule(
        public_v4.into(),
        &["198.51.100.0/24"],
        &["198.51.100.10/32"],
    );
    assert!(
        source_allowed(program, ipv4_udp, first_client),
        "the old rule stays active while staging"
    );
    assert!(
        !source_allowed(program, ipv4_udp, second_client),
        "staging must not admit a client"
    );

    rules
        .insert(ipv4_udp, &replacement, 0)
        .expect("switch the IPv4 UDP rule");
    assert!(
        !source_allowed(program, ipv4_udp, first_client),
        "the old rule must stop granting access"
    );
    assert!(
        source_allowed(program, ipv4_udp, second_client),
        "the replacement grants access"
    );
    assert!(
        source_allowed(program, ipv6_udp, ipv6_client),
        "the IPv6 rule still applies"
    );

    let empty = source_rule(public_v4.into(), &[], &["0.0.0.0/0"]);
    rules
        .insert(ipv4_udp, &empty, 0)
        .expect("replace the IPv4 rule with an empty grant");
    assert!(
        !source_allowed(program, ipv4_udp, second_client),
        "an empty grant must deny access"
    );
}
