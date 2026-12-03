use super::platform::source_policies::{SourcePolicies, source_address};
use super::socket_key::NodePortSocketKey;
use super::source_keys::SourcePolicyProbe;
use aya::maps::{Array, HashMap as BpfHashMap, HashOfMaps, MapData, PerCpuArray};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, EbpfLoader};
use etherparse::{Ethernet2Header, Ipv6Header, PacketBuilder, UdpHeader};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Barrier};

use crate::network::embedded_bpf::{BpfObject, BpfObjectResolver};

use super::flow_events;
use super::flow_keys::{
    ClientFlow, FIRST_SOURCE_PORT, FlowProbe, PAGE_COUNT, PORT_COUNT, PORT_PAGES_MAP,
    PORTS_PER_PAGE, PROBE_ADVANCE, PROBE_ALLOCATE, PROBE_RECLAIM, PROBE_REPLY, PROBE_REQUEST,
    PortDestination, PortPage, PortPageKey, REMOVING_PAGE, SOURCE_TABLE_FLAGS, SOURCE_TABLES_MAP,
    SourceHeader, SourceSlot, TCP_CLOSE_GRACE_NS, TCP_IDLE_NS, TCP_OPENING_IDLE_NS, TranslatedPort,
    WORDS_PER_PAGE, reuse_delay,
};

const PROBE: &str = "nodeport_flow_probe";
const ETHERNET_HEADER_LEN: usize = 14;
const EXPERIMENTAL_ETHERTYPE: u16 = 0x88b5;
const FRAME_LEN: usize = ETHERNET_HEADER_LEN + size_of::<FlowProbe>();
const EXTERNAL: u8 = 0;
const LOOPBACK: u8 = 1;
const OVERLAY_IFINDEX: u32 = 42;
const SOURCE_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 192);
const BPF_F_LOCK: u64 = 4;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

/// Load isolated maps so the kernel tests cannot change live NodePort state.
fn load_probe(client_capacity: u32, port_capacity: u32, page_capacity: u32) -> Option<Ebpf> {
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
        .map_max_entries("FLOW_PORTS", port_capacity)
        .map_max_entries(PORT_PAGES_MAP, page_capacity)
        .load(bytes)
        .expect("create private NodePort flow maps");
    let program: &mut SchedClassifier = bpf.program_mut(PROBE).unwrap().try_into().unwrap();
    program.load().expect("verify the NodePort flow classifier");
    install_sources(&mut bpf, &[SOURCE_IP]);
    Some(bpf)
}

/// Give the probe a real source table so it follows the same allocation path
/// as incoming traffic. Tests can replace the default single address.
fn install_sources(bpf: &mut Ebpf, addresses: &[Ipv4Addr]) {
    type SourceTable = Array<MapData, SourceSlot>;

    let map = bpf
        .map_mut(SOURCE_TABLES_MAP)
        .expect("find the source table index");
    let mut sources =
        HashOfMaps::<_, u32, SourceTable>::try_from(map).expect("open the source table index");
    let count = u32::try_from(addresses.len()).expect("count the fixture addresses");
    let mut table = SourceTable::create(count + 1, SOURCE_TABLE_FLAGS)
        .expect("create a source table for the probe");

    let header = SourceHeader {
        mac: [0; 6],
        tcp_mss: 1400,
        count,
        padding: [0; 4],
    };
    table
        .set(0, SourceSlot { header }, 0)
        .expect("write the probe source table header");
    for (slot, &ip) in (1..=count).zip(addresses) {
        let address = source_address(ip.into());
        table
            .set(slot, SourceSlot { address }, 0)
            .expect("write the probe source address");
    }

    sources
        .insert(OVERLAY_IFINDEX, &table, 0)
        .expect("publish the source table for the probe");
}

/// Read one counter across all CPUs after the test packets have returned.
fn flow_event(bpf: &Ebpf, event: u32) -> u64 {
    let events = PerCpuArray::<_, u64>::try_from(
        bpf.map(flow_events::MAP_NAME)
            .expect("find the flow counters"),
    )
    .expect("open the flow counters");
    events
        .get(&event, 0)
        .expect("read the flow event")
        .iter()
        .sum()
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

    let source = if client.is_ipv4() {
        IpAddr::V4(SOURCE_IP)
    } else {
        "fd42::192"
            .parse()
            .expect("parse the IPv6 publisher address")
    };
    FlowProbe {
        client: ClientFlow {
            client_ip: source_address(client),
            publication_id,
            client_port: 40_000_u16.to_be(),
            origin: EXTERNAL,
            padding: [0; 5],
        },
        port: TranslatedPort {
            backend_ip: source_address(backend),
            source_ip: source_address(source),
            overlay_ifindex: OVERLAY_IFINDEX,
            source_port: source_port.to_be(),
            target_port: 8_080_u16.to_be(),
            protocol: super::NODEPORT_PROTO_UDP,
            family: if client.is_ipv4() { 4 } else { 6 },
            padding: [0; 2],
        },
        operation: PROBE_REQUEST,
        now_ns: 100,
        idle_ns: 100,
        reuse_delay_ns: 50,
        public_port: 8443_u16.to_be(),
        reverse: 0,
        padding: 0,
        tcp: Default::default(),
        tail_padding: [0; 4],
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
pub(super) fn claim(program: &SchedClassifier, probe: FlowProbe) -> u16 {
    assignment(program, probe).map_or(0, |port| u16::from_be(port.source_port))
}

/// Read the chosen source address and port for a successful opening packet.
fn assignment(program: &SchedClassifier, probe: FlowProbe) -> Option<TranslatedPort> {
    let (matched, frame) = run(program, probe);
    if matched == 0 {
        return None;
    }

    // The translated tuple begins at the unaligned Ethernet payload offset.
    Some(unsafe {
        frame
            .as_ptr()
            .add(ETHERNET_HEADER_LEN)
            .cast::<TranslatedPort>()
            .read_unaligned()
    })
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

/// Advance a TCP flow with a packet from the client or backend at the supplied time.
fn advance(
    program: &SchedClassifier,
    mut probe: FlowProbe,
    now_ns: u64,
    flags: u8,
    reverse: bool,
) -> bool {
    probe.operation = PROBE_ADVANCE;
    probe.now_ns = now_ns;
    probe.tcp.flags = flags;
    probe.reverse = u8::from(reverse);
    run(program, probe).0 == 1
}

/// Allocate the first SYN through the same port allocator as public ingress.
fn opening_tcp_flow(program: &SchedClassifier, client: &str) -> FlowProbe {
    let mut flow = request(client, "10.42.0.8", 1, 40_000);
    flow.port.protocol = libc::IPPROTO_TCP as u8;
    flow.operation = PROBE_ALLOCATE;
    flow.tcp.flags = TCP_SYN;
    flow.port = assignment(program, flow).expect("assign a translated port for the SYN");
    flow
}

/// Every address must retain its deadline even when the ownership map spans several batches.
#[test]
fn nodeport_withdrawal_reads_every_batch_of_flow_deadlines() {
    let Some(bpf) = load_probe(1024, 1024, 1024) else {
        return;
    };
    let program = classifier(&bpf);
    let mut flow = request("192.0.2.1", "10.42.0.8", 1, 40_000);
    let mut expected = Vec::new();
    for slot in 0..513u16 {
        let [subnet, host] = slot.to_be_bytes();
        let address = IpAddr::V4(Ipv4Addr::new(10, 42, subnet, host));
        flow.client.client_port = (10_000 + slot).to_be();
        flow.port.source_ip = source_address(address);
        assert_eq!(
            claim(program, flow),
            40_000,
            "allocate a translation on {address}"
        );
        let deadline = flow.now_ns + flow.idle_ns + reuse_delay(flow.port.protocol);
        expected.push((address, deadline));
        flow.now_ns += 1;
    }

    let map = bpf
        .map("FLOW_PORTS")
        .expect("find the probe's ownership map");
    let deadlines = super::recovery::FlowDeadlines::scan(map, |index| index == OVERLAY_IFINDEX)
        .expect("read the ownership map");

    for (address, deadline) in expected {
        assert_eq!(
            deadlines.last_deadline(OVERLAY_IFINDEX, address),
            deadline,
            "reuse deadline for {address}"
        );
    }
}

/// An unanswered SYN must expire on the opening timer, including after a SYN retransmission.
#[test]
fn nodeport_reclaims_an_unanswered_handshake_after_the_opening_timeout() {
    let Some(bpf) = load_probe(2, 2, 2) else {
        return;
    };
    let program = classifier(&bpf);
    let mut flow = opening_tcp_flow(program, "192.0.2.10");
    let retry = flow.now_ns + TCP_OPENING_IDLE_NS - 1;
    assert!(
        advance(program, flow, retry, TCP_SYN, false),
        "accept a SYN retransmission"
    );

    let expiry = retry + TCP_OPENING_IDLE_NS;
    assert!(
        !advance(program, flow, expiry, TCP_SYN, false),
        "the opening translation has expired"
    );

    flow.now_ns = expiry;
    flow.reuse_delay_ns = reuse_delay(flow.port.protocol);
    assert!(
        !reclaim(program, flow),
        "the retired port must still wait for delayed replies"
    );
    flow.now_ns += flow.reuse_delay_ns - 1;
    assert!(
        !reclaim(program, flow),
        "the port is still reserved just before its reuse deadline"
    );
    flow.now_ns += 1;
    assert!(
        reclaim(program, flow),
        "the port becomes reusable at the deadline"
    );
}

/// A client can start over as soon as its unanswered opening expires, even before cleanup.
#[test]
fn nodeport_accepts_a_new_opening_when_the_previous_handshake_expires() {
    let Some(bpf) = load_probe(2, 2, 2) else {
        return;
    };
    let program = classifier(&bpf);
    let first = opening_tcp_flow(program, "192.0.2.10");
    let mut next = first;
    next.tcp.sequence = 50_000;
    let deadline = first.now_ns + TCP_OPENING_IDLE_NS;

    assert!(
        !advance(program, next, deadline - 1, TCP_SYN, false),
        "a different SYN cannot replace an opening that is still live"
    );

    next.now_ns = deadline;
    let port = assignment(program, next).expect("assign the new opening at the idle deadline");
    assert_ne!(port, first.port, "the previous translated port is reserved");
}

/// Only a completed handshake can earn the established TCP idle timeout.
#[test]
fn nodeport_promotes_the_idle_timeout_after_the_client_acknowledges_the_backend() {
    let Some(bpf) = load_probe(3, 3, 3) else {
        return;
    };
    let program = classifier(&bpf);
    let mut opening = opening_tcp_flow(program, "192.0.2.10");
    let mut established = opening_tcp_flow(program, "192.0.2.11");
    let mut client_only = opening_tcp_flow(program, "192.0.2.12");

    let backend_reply = opening.now_ns + 1;
    for flow in [opening, established] {
        assert!(advance(
            program,
            flow,
            backend_reply,
            TCP_SYN | TCP_ACK,
            true
        ));
    }

    let client_ack = backend_reply + 1;
    established.tcp.acknowledgment = 1;
    assert!(advance(program, established, client_ack, TCP_ACK, false));
    assert!(advance(program, client_only, client_ack, TCP_ACK, false));

    opening.now_ns = backend_reply + TCP_OPENING_IDLE_NS;
    assert!(
        reply(program, opening).is_none(),
        "a SYN-ACK alone still has the opening timeout"
    );

    client_only.now_ns = client_ack + TCP_OPENING_IDLE_NS;
    assert!(
        reply(program, client_only).is_none(),
        "a client ACK alone still has the opening timeout"
    );

    established.now_ns = client_ack + TCP_IDLE_NS - 1;
    assert_eq!(
        reply(program, established),
        Some(established.client),
        "the completed handshake should retain its port through the established idle interval"
    );
    established.now_ns += 1;
    assert!(
        reply(program, established).is_none(),
        "the established flow expires at its idle deadline"
    );
}

/// Keep both lookups through the final TCP ACK, then hold the port for late packets.
#[test]
fn nodeport_forwards_the_final_tcp_ack_before_retiring_the_flow() {
    let Some(bpf) = load_probe(2, 2, 2) else {
        return;
    };
    let program = classifier(&bpf);
    let mut flow = opening_tcp_flow(program, "192.0.2.10");

    flow.tcp.acknowledgment = 1;
    assert!(advance(program, flow, 101, TCP_SYN | TCP_ACK, true));
    flow.tcp.sequence = 1;
    assert!(advance(program, flow, 102, TCP_ACK, false));
    assert!(advance(program, flow, 103, TCP_FIN | TCP_ACK, false));
    assert!(
        advance(program, flow, 104, TCP_FIN | TCP_ACK, false),
        "a retransmitted client FIN must leave the reply path open"
    );

    let backend_fin = 105;
    flow.tcp.acknowledgment = 2;
    assert!(advance(program, flow, backend_fin, TCP_FIN | TCP_ACK, true));
    assert!(
        advance(program, flow, 106, TCP_ACK, false),
        "the backend needs the final ACK to finish closing its socket"
    );
    let mut opening_syn = flow;
    opening_syn.tcp.sequence = 0;
    assert!(
        !advance(program, opening_syn, 107, TCP_SYN, false),
        "a duplicate of the original SYN must not reopen the closing connection"
    );

    let deadline = backend_fin + TCP_CLOSE_GRACE_NS;
    assert!(
        advance(program, flow, deadline - 1, TCP_FIN | TCP_ACK, true),
        "a lost final ACK can make the backend send its FIN again"
    );
    assert!(
        !advance(program, flow, deadline, TCP_ACK, false),
        "later packets must not extend the close window"
    );
    flow.now_ns = deadline;
    assert!(!reclaim(program, flow), "the port enters its reuse window");
    flow.now_ns += flow.reuse_delay_ns;
    assert!(
        reclaim(program, flow),
        "the port is free after the reuse window"
    );
}

/// A reconnect gets a fresh port even if the worker has not visited the previous close yet.
#[test]
fn nodeport_reconnects_while_the_previous_translated_port_is_reserved() {
    for reconnect_delay in [1, TCP_CLOSE_GRACE_NS] {
        let Some(bpf) = load_probe(2, 4, 8) else {
            return;
        };
        let program = classifier(&bpf);
        let mut first = opening_tcp_flow(program, "192.0.2.10");
        first.tcp.acknowledgment = 1;
        assert!(advance(program, first, 101, TCP_SYN | TCP_ACK, true));
        first.tcp.sequence = 1;
        assert!(advance(program, first, 102, TCP_ACK, false));
        assert!(advance(program, first, 103, TCP_FIN | TCP_ACK, false));

        let mut next = first;
        next.tcp.sequence = 50_000;
        next.now_ns = 104;
        assert!(
            !advance(program, next, next.now_ns, TCP_SYN, false),
            "a new opening cannot take over a half-closed flow"
        );

        first.tcp.acknowledgment = 2;
        let close = 105;
        assert!(advance(program, first, close, TCP_FIN | TCP_ACK, true));

        next.now_ns = close + reconnect_delay;
        next.port = assignment(program, next).expect("assign the reconnect a port before cleanup");
        assert_ne!(next.port, first.port, "the previous port is still reserved");
        assert_eq!(
            assignment(program, next),
            Some(next.port),
            "a repeated SYN keeps the new port"
        );

        let now = next.now_ns + 1;
        next.tcp.acknowledgment = next.tcp.sequence + 1;
        assert!(advance(program, next, now, TCP_SYN | TCP_ACK, true));
        next.tcp.sequence += 1;
        assert!(advance(program, next, now + 1, TCP_ACK, false));

        first.now_ns = now + 2;
        assert!(
            reply(program, first).is_none(),
            "late backend traffic must lose its reply path"
        );
        assert!(
            !reclaim(program, first),
            "the previous port must remain reserved for late replies"
        );

        let mut stale = first;
        stale.port = next.port;
        stale.tcp.sequence = 0;
        assert!(
            !advance(program, stale, now + 3, TCP_SYN, false),
            "a delayed opening cannot replace the new flow"
        );
        stale.tcp.sequence = 2;
        assert!(
            !advance(program, stale, now + 4, TCP_RST, false),
            "a reset from the old sequence space cannot retire the new flow"
        );

        stale.tcp.sequence = 1;
        assert!(
            advance(program, stale, now + 5, TCP_FIN | TCP_ACK, false),
            "the backend can evaluate a delayed FIN without closing the replacement"
        );
        assert!(
            advance(program, next, now + 6, TCP_FIN | TCP_ACK, true),
            "the replacement backend can finish sending before the client"
        );

        next.now_ns = now + TCP_CLOSE_GRACE_NS + 7;
        next.tcp.payload_len = 8;
        assert!(
            advance(program, next, next.now_ns, TCP_ACK, false),
            "the client can still send data on the half-closed replacement"
        );
        assert_eq!(
            reply(program, next),
            Some(next.client),
            "replies still belong to the reconnect"
        );

        first.now_ns = now + reuse_delay(first.port.protocol);
        assert!(
            reclaim(program, first),
            "the previous port can now be reused"
        );
        next.now_ns = first.now_ns;
        assert_eq!(
            reply(program, next),
            Some(next.client),
            "reclaiming the old port must preserve the new client index"
        );
    }
}

/// A FIN can carry the last bytes of a stream. Only an ACK covering the FIN itself completes
/// that direction of the close, including when the client sequence wraps during the payload.
#[test]
fn nodeport_waits_for_the_backend_to_acknowledge_data_and_fin() {
    let Some(bpf) = load_probe(2, 4, 8) else {
        return;
    };
    let program = classifier(&bpf);
    let mut client = request("192.0.2.10", "10.42.0.8", 1, 40_000);
    client.operation = PROBE_ALLOCATE;
    client.port.protocol = libc::IPPROTO_TCP as u8;
    client.tcp.flags = TCP_SYN;
    client.tcp.sequence = u32::MAX - 4;
    client.port = assignment(program, client).expect("allocate the opening SYN");

    let mut backend = client;
    backend.tcp.sequence = 300;
    backend.tcp.acknowledgment = client.tcp.sequence + 1;
    assert!(advance(program, backend, 101, TCP_SYN | TCP_ACK, true));

    client.tcp.sequence += 1;
    client.tcp.acknowledgment = 20;
    assert!(
        !advance(program, client, 102, TCP_FIN | TCP_ACK, false),
        "a delayed FIN cannot acknowledge a different backend handshake"
    );
    client.tcp.acknowledgment = backend.tcp.sequence + 1;
    assert!(advance(program, client, 103, TCP_ACK, false));

    backend.tcp.sequence += 1;
    assert!(advance(program, backend, 104, TCP_FIN | TCP_ACK, true));
    client.tcp.acknowledgment = backend.tcp.sequence + 1;
    client.tcp.payload_len = 8;
    assert!(advance(program, client, 105, TCP_FIN | TCP_ACK, false));
    let payload_end = client.tcp.sequence.wrapping_add(client.tcp.payload_len);
    backend.tcp.acknowledgment = payload_end;
    assert!(advance(program, backend, 106, TCP_ACK, true));

    let mut reconnect = client;
    reconnect.tcp.sequence = 800;
    reconnect.tcp.payload_len = 0;
    reconnect.now_ns = 107;
    assert!(
        !advance(program, reconnect, reconnect.now_ns, TCP_SYN, false),
        "acknowledging only the data must leave the previous connection in place"
    );
    backend.tcp.acknowledgment = payload_end.wrapping_add(1);
    assert!(advance(program, backend, 108, TCP_ACK, true));

    reconnect.now_ns = 109;
    reconnect.port =
        assignment(program, reconnect).expect("reconnect after acknowledgment of the FIN");
    assert_ne!(reconnect.port, client.port);
    reconnect.tcp.sequence += 1;
    assert!(advance(program, reconnect, 110, TCP_RST, false));
    assert!(
        reply(program, reconnect).is_none(),
        "a reset in the new sequence space must retire the reconnect"
    );
}

/// A computed zero still needs a UDP checksum on the wire. Linux rejects IPv6
/// datagrams that carry a zero in the checksum field.
#[test]
fn nodeport_encodes_a_zero_udp_checksum_as_all_ones() {
    let Some(mut bpf) = load_probe(2, 2, 2) else {
        return;
    };
    let program: &mut SchedClassifier = bpf
        .program_mut("nodeport_udp_checksum_probe")
        .expect("find the checksum probe")
        .try_into()
        .expect("open the checksum probe");
    program.load().expect("verify the checksum probe");

    let ip = Ipv6Header {
        source: "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
        destination: "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets(),
        ..Ipv6Header::default()
    };
    let client_port = 40_000;
    let public_port = 8443;
    let backend_port = 8080;

    // Choose a payload whose checksum becomes zero only after replacing the public port.
    let payload = (0..=u16::MAX)
        .map(u16::to_be_bytes)
        .find(|payload| {
            UdpHeader::with_ipv6_checksum(client_port, backend_port, &ip, payload)
                .expect("compute a checksum for the two-byte payload")
                .checksum
                == u16::MAX
        })
        .expect("find a payload that needs the all-ones encoding");
    let input = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(ip.source, ip.destination, 64)
        .udp(client_port, public_port);
    let mut frame = Vec::with_capacity(input.size(payload.len()));
    input
        .write(&mut frame, &payload)
        .expect("encode the request");
    let transport_offset = Ethernet2Header::LEN + Ipv6Header::LEN;
    let (original, _) =
        UdpHeader::from_slice(&frame[transport_offset..]).expect("read the request");
    assert_ne!(
        original.checksum,
        u16::MAX,
        "the rewrite must change the checksum"
    );

    let mut output = vec![0; frame.len()];
    let result = program
        .test_run(TestRunOptions {
            data_in: Some(&frame),
            data_out: Some(&mut output),
            ..Default::default()
        })
        .expect("run the checksum rewrite in the kernel");
    assert_eq!(result.return_value, 1, "the UDP port rewrite must succeed");
    let (rewritten, _) =
        UdpHeader::from_slice(&output[transport_offset..]).expect("read the translated request");
    assert_eq!(rewritten.destination_port, backend_port);
    assert_eq!(
        rewritten.checksum,
        u16::MAX,
        "IPv6 UDP must carry the all-ones encoding"
    );
}

/// Allow reuse between backend addresses while keeping one owner per tuple on the wire.
#[test]
fn nodeport_translated_ports_can_be_reused_across_backends() {
    let Some(bpf) = load_probe(8, 8, 8) else {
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
        let same_backend = request(second_client, first_backend, 2, 52_001);
        let other_backend = request(second_client, second_backend, 2, 52_001);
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

/// Preserve the original port when possible and allocate past the old 64-port limit
/// even when every client asks for the same source port.
#[test]
fn nodeport_allocator_preserves_a_free_port_and_handles_collisions() {
    const CLIENTS: u16 = 128;
    const PREFERRED: u16 = 40_000;

    let Some(bpf) = load_probe(u32::from(CLIENTS), u32::from(CLIENTS), u32::from(CLIENTS)) else {
        return;
    };
    let program = classifier(&bpf);
    let mut probe = request("192.0.2.1", "198.51.100.1", 1, 0);
    probe.operation = PROBE_ALLOCATE;
    probe.client.client_port = PREFERRED.to_be();

    let first = claim(program, probe);
    assert_eq!(first, PREFERRED, "the first client has no port collision");

    let mut assigned = HashSet::from([first]);
    for client in 2..=CLIENTS {
        probe.client.client_ip = source_address(Ipv4Addr::new(192, 0, 2, client as u8).into());
        let port = claim(program, probe);
        assert!(
            port >= FIRST_SOURCE_PORT,
            "client {client} should get a usable port"
        );
        assert!(
            assigned.insert(port),
            "client {client} should get its own port"
        );

        let mut reply_probe = probe;
        reply_probe.port.source_port = port.to_be();
        assert_eq!(reply(program, reply_probe), Some(probe.client));
    }
}

/// Competing first packets converge on one backend and port, including on retransmit.
#[test]
fn nodeport_flow_concurrent_requests_keep_the_winner() {
    let Some(bpf) = load_probe(8, 8, 8) else {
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
        let expected = (candidate.port.source_port == first_port.to_be()).then_some(first.client);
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
    let Some(bpf) = load_probe(1, 8, 8) else {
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
        !reclaim(program, second),
        "the failed client insert should release its unpublished reverse tuple immediately"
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

    let mut reopened = first;
    reopened.port.source_port = second.port.source_port;
    reopened.now_ns = 201;
    reopened.idle_ns = 1;

    assert_eq!(
        claim(program, reopened),
        u16::from_be(reopened.port.source_port),
        "the same client should be able to open a new flow while its old port is reserved"
    );
    assert_eq!(
        reply(program, first),
        None,
        "a reply to the retired port must not use the client's new flow"
    );
    assert_eq!(
        reply(program, reopened),
        Some(reopened.client),
        "only the new translated port should deliver replies"
    );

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

    reopened.now_ns = 252;
    assert!(
        reclaim(program, reopened),
        "reclaim the second expired flow"
    );
    second.now_ns = 252;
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

/// A full reverse map must reject new ports without disturbing the current owner.
#[test]
fn nodeport_full_reverse_map_preserves_live_owner() {
    let Some(bpf) = load_probe(4, 1, 4) else {
        return;
    };
    let program = classifier(&bpf);
    let first = request("192.0.2.1", "198.51.100.1", 1, 52001);
    let mut second = request("192.0.2.2", "198.51.100.1", 1, 52002);
    second.operation = PROBE_ALLOCATE;

    assert_eq!(
        claim(program, first),
        52001,
        "fill the one-entry reverse map"
    );
    assert_eq!(
        claim(program, second),
        0,
        "a different port cannot fit in the map"
    );

    assert_eq!(
        flow_event(&bpf, flow_events::FLOW_MAP_INSERT_FAILURE),
        1,
        "an ownership map ran out of entries"
    );
    assert_eq!(
        flow_event(&bpf, flow_events::PORT_RANGE_FULL),
        0,
        "a full ownership map should not be reported as a full port range"
    );

    assert_eq!(
        claim(program, first),
        52001,
        "keep the first client's original assignment"
    );
    assert_eq!(
        reply(program, first),
        Some(first.client),
        "preserve the first client's reply path"
    );
}

/// Hold every port except one for a single backend, then use the normal allocator
/// to find the last port and report exhaustion on the following request.
#[test]
fn nodeport_allocates_the_last_free_source_port() {
    const FREE_PORT: u16 = u16::MAX - 17;

    let Some(bpf) = load_probe(PORT_COUNT + 1, PORT_COUNT + 1, PAGE_COUNT) else {
        return;
    };
    let program = classifier(&bpf);
    let mut existing = request("192.0.2.1", "198.51.100.1", 1, FIRST_SOURCE_PORT);

    // Every existing flow uses a different original and translated port. Both
    // ownership maps have room for one more request after the range fills up.
    for number in (FIRST_SOURCE_PORT..=u16::MAX).filter(|number| *number != FREE_PORT) {
        existing.client.client_port = number.to_be();
        existing.port.source_port = number.to_be();
        assert_eq!(
            claim(program, existing),
            number,
            "hold translated port {number}"
        );
    }

    let mut last = request("192.0.2.2", "198.51.100.1", 1, 0);
    last.operation = PROBE_ALLOCATE;
    assert_eq!(
        claim(program, last),
        FREE_PORT,
        "an occupied preferred port must lead to the last free port in the range"
    );

    let mut next = last;
    next.client.client_ip = source_address(Ipv4Addr::new(192, 0, 2, 3).into());
    assert_eq!(
        claim(program, next),
        0,
        "every usable port should now be reserved"
    );

    assert_eq!(
        flow_event(&bpf, flow_events::PORT_RANGE_FULL),
        1,
        "the only rejection should be a full port range"
    );
    assert_eq!(
        flow_event(&bpf, flow_events::FLOW_MAP_INSERT_FAILURE),
        0,
        "both ownership maps still have room"
    );

    last.port.source_port = FREE_PORT.to_be();
    assert_eq!(
        reply(program, last),
        Some(last.client),
        "the last port should deliver replies"
    );
    assert_eq!(
        reply(program, existing),
        Some(existing.client),
        "filling the range must preserve earlier flows"
    );

    let reusable_port = FIRST_SOURCE_PORT + 70;
    let mut expired = existing;
    expired.port.source_port = reusable_port.to_be();
    expired.now_ns += expired.idle_ns + expired.reuse_delay_ns;
    assert!(
        reclaim(program, expired),
        "reclaim one port from a full page"
    );

    next.now_ns = expired.now_ns;
    assert_eq!(
        claim(program, next),
        reusable_port,
        "reclaiming a port should make the page searchable again"
    );
}

/// Cover the full pool within the page limit, and count separately when it
/// takes more probes to check a larger pool or when a page is being removed.
#[test]
fn nodeport_allocator_searches_across_the_source_pool() {
    const ADDRESSES: u32 = 9;
    const FREE_PAGE: u32 = PAGE_COUNT - 1;
    const FREE_PORT: u16 = FIRST_SOURCE_PORT + FREE_PAGE as u16 * PORTS_PER_PAGE;

    let Some(mut bpf) = load_probe(2, 2, ADDRESSES * PAGE_COUNT) else {
        return;
    };
    let addresses: Vec<_> = (192..192 + ADDRESSES as u8)
        .map(|last| Ipv4Addr::new(10, 42, 0, last))
        .collect();
    let small_pool = &addresses[..4];
    install_sources(&mut bpf, small_pool);

    let mut probe = request("192.0.2.1", "198.51.100.1", 1, 0);
    probe.operation = PROBE_ALLOCATE;
    let full = PortPage {
        lock: 0,
        occupied_count: PORTS_PER_PAGE,
        full_words: u16::MAX,
        occupied: [u64::MAX; WORDS_PER_PAGE],
    };
    let free_key = PortPageKey {
        destination: PortDestination::from(&probe.port),
        source_ip: source_address(small_pool[3].into()),
        page: FREE_PAGE,
    };
    {
        let map = bpf.map_mut(PORT_PAGES_MAP).expect("find the port pages");
        let mut pages = BpfHashMap::try_from(map).expect("open the port pages");
        for &address in &addresses {
            for page in 0..PAGE_COUNT {
                let key = PortPageKey {
                    source_ip: source_address(address.into()),
                    page,
                    ..free_key
                };
                pages
                    .insert(key, full, BPF_F_LOCK)
                    .expect("fill a port page");
            }
        }

        let mut last_free = full;
        last_free.occupied_count -= 1;
        last_free.full_words &= !1;
        last_free.occupied[0] &= !1;
        pages
            .insert(free_key, last_free, BPF_F_LOCK)
            .expect("free one port on the fourth source address");
    }

    let port = assignment(classifier(&bpf), probe)
        .expect("find the only free port anywhere in the four-address pool");
    assert_eq!(port.source_ip, free_key.source_ip, "use the fourth address");
    assert_eq!(
        u16::from_be(port.source_port),
        FREE_PORT,
        "use its free port"
    );

    probe.client.client_ip = source_address(Ipv4Addr::new(192, 0, 2, 2).into());
    assert_eq!(
        claim(classifier(&bpf), probe),
        0,
        "all four addresses are full"
    );
    assert_eq!(flow_event(&bpf, flow_events::PORT_RANGE_FULL), 1);

    {
        let map = bpf.map_mut(PORT_PAGES_MAP).expect("find the port pages");
        let mut pages = BpfHashMap::try_from(map).expect("open the port pages");
        let removing_key = PortPageKey {
            page: FREE_PAGE - 1,
            ..free_key
        };
        let removing = PortPage {
            occupied_count: REMOVING_PAGE,
            ..full
        };
        pages
            .insert(removing_key, removing, BPF_F_LOCK)
            .expect("mark one page for concurrent removal");
    }

    assert_eq!(claim(classifier(&bpf), probe), 0);
    assert_eq!(flow_event(&bpf, flow_events::PORT_SEARCH_CONTENTION), 1);
    assert_eq!(flow_event(&bpf, flow_events::PORT_RANGE_FULL), 1);

    install_sources(&mut bpf, &addresses);
    assert_eq!(claim(classifier(&bpf), probe), 0);
    assert_eq!(flow_event(&bpf, flow_events::PORT_SEARCH_BUDGET), 1);
    assert_eq!(
        flow_event(&bpf, flow_events::PORT_RANGE_FULL),
        1,
        "unchecked pages must not be reported as full"
    );
    assert_eq!(flow_event(&bpf, flow_events::FLOW_MAP_INSERT_FAILURE), 0);
}

/// The last port to leave a page must release the page for a different destination.
#[test]
fn nodeport_releases_an_empty_port_page() {
    let Some(bpf) = load_probe(2, 2, 1) else {
        return;
    };
    let program = classifier(&bpf);
    let mut first = request("192.0.2.1", "198.51.100.1", 1, 52_001);
    let mut second = request("192.0.2.2", "198.51.100.2", 1, 0);
    second.operation = PROBE_ALLOCATE;
    second.client.client_port = first.port.source_port;

    assert_eq!(claim(program, first), 52_001, "fill the one-entry page map");
    assert_eq!(
        claim(program, second),
        0,
        "a second destination needs its own page"
    );

    first.now_ns += first.idle_ns + first.reuse_delay_ns;
    assert!(
        reclaim(program, first),
        "release the page after the last port expires"
    );
    second.now_ns = first.now_ns;
    assert_eq!(
        claim(program, second),
        52_001,
        "the second destination should be able to allocate a page"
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

/// Gives the kernel policy tests a deployment identity for the ranges they install.
pub(super) fn policy_manifest(source_cidrs: Arc<[String]>) -> super::NodePortManifest {
    super::NodePortManifest {
        service_id: uuid::Uuid::new_v4(),
        id: uuid::Uuid::new_v4(),
        generation: 1,
        source_cidrs,
    }
}

/// Prove a staged rule is invisible until it replaces the installed rule for its own socket.
#[test]
fn nodeport_source_policy_replaces_one_socket_rule() {
    let Some(mut bpf) = load_probe(8, 8, 8) else {
        return;
    };
    let mut policies = SourcePolicies::open(&mut bpf).expect("open the source policy maps");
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

    let manifest = policy_manifest(Arc::from([
        "192.0.2.128/25".to_owned(),
        "2001:db8:20::/48".to_owned(),
    ]));
    let original = policies
        .stage(ipv4_udp, &manifest)
        .expect("stage the IPv4 rule")
        .expect("the rule contains an IPv4 prefix");
    let ipv6 = policies
        .stage(ipv6_udp, &manifest)
        .expect("stage the IPv6 rule")
        .expect("the rule contains an IPv6 prefix");

    let applied_ipv4 = policies
        .publish(ipv4_udp, original)
        .expect("publish the IPv4 UDP rule");
    let applied_ipv6 = policies
        .publish(ipv6_udp, ipv6)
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

    let replacement = policies
        .stage(
            ipv4_udp,
            &policy_manifest(Arc::from(["198.51.100.10/32".to_owned()])),
        )
        .expect("stage the replacement IPv4 rule")
        .expect("the replacement contains an IPv4 prefix");
    assert!(
        source_allowed(program, ipv4_udp, first_client),
        "the old rule stays active while staging"
    );
    assert!(
        !source_allowed(program, ipv4_udp, second_client),
        "staging must not admit a client"
    );

    policies
        .publish(ipv4_udp, replacement)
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

    policies
        .clear(ipv4_udp)
        .expect("withdraw the IPv4 rule when the manifest clears its ranges");
    assert!(
        !source_allowed(program, ipv4_udp, second_client),
        "clearing the rule must deny external access"
    );
}
