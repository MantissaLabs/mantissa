use super::nodeport_socket_key::NodePortSocketKey;
use super::nodeport_source_keys::SourcePolicyProbe;
use super::platform::source_policies::{SourcePrefixMap, build_source_rule, source_address};
use aya::maps::{HashMap as BpfHashMap, HashOfMaps};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, EbpfLoader};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Barrier;

use crate::network::embedded_bpf::{BpfObject, BpfObjectResolver};

use super::flow_keys::{
    ClientFlow, FlowProbe, PORTS_PER_POOL, PROBE_ALLOCATE, PROBE_RECLAIM, PROBE_REPLY,
    PROBE_REQUEST, PortPool, PortPoolKey, TranslatedPort,
};

const PROBE: &str = "nodeport_flow_probe";
const ETHERNET_HEADER_LEN: usize = 14;
const EXPERIMENTAL_ETHERTYPE: u16 = 0x88b5;
const FRAME_LEN: usize = ETHERNET_HEADER_LEN + size_of::<FlowProbe>();
const EXTERNAL: u8 = 1;
const LOOPBACK: u8 = 2;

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

/// Create a test flow with a selected backend.
fn request(client: &str, backend: &str, publication_id: u64, source_port: u16) -> FlowProbe {
    let client = client.parse::<IpAddr>().unwrap();
    let backend = backend.parse::<IpAddr>().unwrap();
    assert_eq!(client.is_ipv4(), backend.is_ipv4());

    FlowProbe {
        client: ClientFlow {
            client_ip: address_bytes(client),
            publication_id,
            client_port: 40000,
            origin: EXTERNAL,
            padding: [0; 5],
        },
        port: TranslatedPort {
            backend_ip: source_address(backend),
            overlay_ifindex: 42,
            source_port,
            target_port: 8080,
            protocol: super::NODEPORT_PROTO_UDP,
            family: if client.is_ipv4() { 4 } else { 6 },
            padding: [0; 2],
        },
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

/// Allow reuse between backend addresses while keeping one owner per tuple on the wire.
#[test]
fn nodeport_translated_ports_can_be_reused_across_backends() {
    let Some(bpf) = load_probe(8) else {
        return;
    };
    let program = classifier(&bpf);

    for (first_client, second_client, first_backend, second_backend) in [
        ("192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2"),
        (
            "2001:db8::1",
            "2001:db8::2",
            "2001:db8:1::1",
            "2001:db8:1::2",
        ),
    ] {
        let first = request(first_client, first_backend, 1, 52001);
        let same_backend = request(second_client, first_backend, 2, first.port.source_port);
        let other_backend = request(second_client, second_backend, 2, first.port.source_port);
        let mut local = first;
        local.client.origin = LOOPBACK;

        assert_eq!(claim(program, first), 52001, "first client must get a port");
        assert_eq!(
            claim(program, local),
            0,
            "loopback needs a distinct assignment"
        );
        assert_eq!(
            claim(program, same_backend),
            0,
            "two publications targeting the same backend cannot share a tuple"
        );
        assert_eq!(
            claim(program, other_backend),
            52001,
            "a different backend can reuse the same translated port"
        );

        assert_eq!(reply(program, first), Some(first.client));
        assert_eq!(reply(program, other_backend), Some(other_backend.client));
    }
}

/// Exercise the allocator with source ports that give many clients the same starting
/// point. Each backend port should be able to use the whole pool before rejecting a flow.
#[test]
fn nodeport_allocator_uses_every_held_port() {
    let Some(mut bpf) = load_probe(2 * (PORTS_PER_POOL as u32 + 1)) else {
        return;
    };
    let mut pools = BpfHashMap::<_, PortPoolKey, PortPool>::try_from(
        bpf.take_map("NODEPORT_PORT_POOLS")
            .expect("find the allocator's private pool map"),
    )
    .expect("open the allocator's private pool map");

    let client_ip = "192.0.2.1";
    let backend = "198.51.100.1";
    let mut probe = request(client_ip, backend, 1, 0);
    probe.operation = PROBE_ALLOCATE;
    let key = PortPoolKey {
        overlay_ifindex: probe.port.overlay_ifindex,
        protocol: probe.port.protocol,
        family: probe.port.family,
        padding: [0; 2],
    };
    let first_held_port = 52_000u16;
    let held_ports = first_held_port..first_held_port + PORTS_PER_POOL as u16;
    let pool = PortPool {
        address: source_address("10.42.0.1".parse().expect("parse the host-access address")),
        ports: std::array::from_fn(|index| (first_held_port + index as u16).to_be()),
    };
    pools.insert(key, pool, 0).expect("publish the test pool");
    let program = classifier(&bpf);

    let cases = [
        ("consecutive client ports", 1, 8080u16),
        (
            "client ports with the same pool offset",
            PORTS_PER_POOL as u16,
            8081,
        ),
    ];
    for (name, step, target_port) in cases {
        probe.client.publication_id = u64::from(target_port);
        probe.port.target_port = target_port.to_be();

        let first_client_port = 40_000u16;
        let mut assigned = HashSet::new();
        for index in 0..PORTS_PER_POOL as u16 {
            let client_port = first_client_port + index * step;
            probe.client.client_port = client_port.to_be();
            let assigned_port = u16::from_be(claim(program, probe));

            assert!(
                held_ports.contains(&assigned_port),
                "{name}: client port {client_port} should get a held port, got {assigned_port}"
            );
            assert!(
                assigned.insert(assigned_port),
                "{name}: each live client should get a different translated port"
            );
        }

        let next_client_port = first_client_port + PORTS_PER_POOL as u16 * step;
        probe.client.client_port = next_client_port.to_be();
        assert_eq!(claim(program, probe), 0, "{name}: the pool is now full");
    }
}

/// Competing first packets converge on one backend and port, including on retransmit.
#[test]
fn nodeport_flow_concurrent_requests_keep_the_winner() {
    let Some(bpf) = load_probe(8) else {
        return;
    };
    let program = classifier(&bpf);
    let first = request("192.0.2.1", "198.51.100.1", 1, 52001);
    let mut second = request("192.0.2.1", "198.51.100.2", 1, 52002);
    second.now_ns = first.now_ns + 1;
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
            "only the winning backend and port accept a reply"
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

    let ranges = ["192.0.2.128/25", "2001:db8:20::/48"];
    let (original, applied_ipv4) =
        build_source_rule(public_v4.into(), &ranges).expect("build the IPv4 rule");
    let (ipv6, applied_ipv6) =
        build_source_rule(public_v6.into(), &ranges).expect("build the IPv6 rule");
    rules
        .insert(ipv4_udp, &original, 0)
        .expect("publish the IPv4 UDP rule");
    rules
        .insert(ipv6_udp, &ipv6, 0)
        .expect("publish the IPv6 UDP rule");

    assert_eq!(&*applied_ipv4, ["192.0.2.128/25"]);
    assert_eq!(&*applied_ipv6, ["2001:db8:20::/48"]);
    assert!(
        source_allowed(program, ipv4_udp, first_client),
        "the manifest range admits the first client"
    );
    assert!(
        !source_allowed(program, ipv4_udp, "192.0.2.10"),
        "an address outside the manifest range must be denied"
    );
    assert!(
        !source_allowed(program, ipv4_tcp, first_client),
        "TCP cannot borrow the UDP rule"
    );
    assert!(
        source_allowed(program, ipv6_udp, ipv6_client),
        "the IPv6 socket has its own rule"
    );

    let (replacement, _) = build_source_rule(public_v4.into(), &["198.51.100.10/32"])
        .expect("build the replacement IPv4 rule");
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

    rules
        .remove(&ipv4_udp)
        .expect("withdraw the IPv4 rule when the manifest clears its ranges");
    assert!(
        !source_allowed(program, ipv4_udp, second_client),
        "clearing the rule must deny external access"
    );
}
