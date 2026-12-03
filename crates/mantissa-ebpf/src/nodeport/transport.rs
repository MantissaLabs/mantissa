use super::checksum::UDP_PROTOCOL;
use super::flow_keys::{TcpSegment, TcpSequences};
use aya_ebpf::programs::TcContext;
use mantissa_ebpf::lb::{ConntrackMetadata, ConntrackVerdict, CONNTRACK_STATE_TCP_FIN_WAIT};
use mantissa_ebpf::net::{self, TcpHeader, UdpHeader};
use mantissa_ebpf::net::{TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN};

pub(super) const TCP_PROTOCOL: u8 = 6;
const CLIENT_FIN_ACKNOWLEDGED: u8 = 1 << 1;
const BACKEND_SENT_FIN: u8 = 1 << 2;
const BACKEND_SENT_SYN_ACK: u8 = 1 << 3;
const CLIENT_ACKED_SYN_ACK: u8 = 1 << 4;
const CLIENT_FIN_PENDING: u8 = 1 << 5;
const BOTH_SENT_FIN: u8 = CLIENT_FIN_ACKNOWLEDGED | BACKEND_SENT_FIN;

impl TcpSegment {
    /// A plain opening SYN can represent a new connection or a retransmission of the original SYN.
    #[inline(always)]
    pub(super) const fn opens_connection(&self) -> bool {
        self.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST) == TCP_FLAG_SYN
    }
}

/// The translation can use the established idle timeout once both sides complete the handshake.
#[inline(always)]
pub(super) const fn handshake_complete(flags: u8) -> bool {
    flags & CLIENT_ACKED_SYN_ACK != 0
}

/// Both directions can finish closing once the backend has acknowledged the client's FIN and sent its own.
#[inline(always)]
pub(super) const fn both_finished(flags: u8) -> bool {
    flags & BOTH_SENT_FIN == BOTH_SENT_FIN
}

/// Read the ports and TCP sequence information before either NodePort hook rewrites the packet.
/// The IP length excludes Ethernet padding that can follow a short TCP segment.
#[inline(always)]
pub fn parse_transport(
    ctx: &TcContext,
    offset: usize,
    protocol: u8,
    transport_len: usize,
) -> Result<(u16, u16, TcpSegment), ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    if protocol == UDP_PROTOCOL {
        let udp: UdpHeader = unsafe { net::read_at(data, data_end, offset).map_err(|_| ())? };
        return Ok((udp.source, udp.dest, TcpSegment::default()));
    }

    let tcp = read_tcp_header(data, data_end, offset)?;
    let header_len = tcp.data_offset();

    // Linux can leave the IP length at zero for a large TCP packet awaiting segmentation.
    let transport_len = if transport_len == 0 && ctx.len() > u32::from(u16::MAX) {
        (ctx.len() as usize).saturating_sub(offset)
    } else {
        transport_len
    };
    let payload_len = transport_len.checked_sub(header_len).ok_or(())?;
    let segment = TcpSegment {
        sequence: u32::from_be(tcp.seq),
        acknowledgment: u32::from_be(tcp.ack_seq),
        payload_len: payload_len as u32,
        flags: tcp.flags(),
        padding: [0; 3],
    };
    Ok((tcp.source, tcp.dest, segment))
}

/// Validate the full advertised TCP header before inspecting flags or options.
#[inline(always)]
pub fn read_tcp_header(data: usize, data_end: usize, offset: usize) -> Result<TcpHeader, ()> {
    let tcp: TcpHeader = unsafe { net::read_at(data, data_end, offset).map_err(|_| ())? };
    let header_len = tcp.data_offset();
    if header_len < size_of::<TcpHeader>() || data + offset + header_len > data_end {
        return Err(());
    }

    Ok(tcp)
}

/// Track both directions of the TCP handshake and close. The idle deadline depends
/// on whether the client acknowledged the backend and whether both peers sent FIN.
#[inline(always)]
pub(super) fn advance_transport(
    sequences: &mut TcpSequences,
    client_initial_sequence: u32,
    mut conntrack: ConntrackMetadata,
    tcp: &TcpSegment,
    now_ns: u64,
    reverse: bool,
) -> ConntrackVerdict {
    if conntrack.protocol != TCP_PROTOCOL {
        return conntrack.advance_forward(0, now_ns);
    }

    let tcp_flags = tcp.flags;
    if !reverse && tcp_flags & TCP_FLAG_SYN != 0 && tcp.sequence != client_initial_sequence {
        return ConntrackVerdict::Reject;
    }

    // The existing translation belongs to the closing connection even if the client sends a SYN.
    if both_finished(conntrack.flags) && tcp_flags & TCP_FLAG_SYN != 0 {
        return ConntrackVerdict::Reject;
    }

    if !reverse && !belongs_to_client_stream(sequences, conntrack.flags, tcp) {
        return ConntrackVerdict::Reject;
    }

    let fin = tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST) == TCP_FLAG_FIN;
    if reverse {
        observe_backend(sequences, conntrack.flags, tcp);
    } else {
        observe_client(sequences, &mut conntrack.flags, tcp);
    }

    if conntrack.flags & CLIENT_FIN_PENDING != 0
        && sequences.client_acknowledged == sequences.client_fin_end
    {
        conntrack.flags = (conntrack.flags & !CLIENT_FIN_PENDING) | CLIENT_FIN_ACKNOWLEDGED;
    }

    // A client FIN outside the new connection's sequence space can still arrive from its
    // predecessor. The backend decides whether to accept it and acknowledges it when it does.
    let tcp_flags = if !reverse && fin && conntrack.flags & CLIENT_FIN_ACKNOWLEDGED == 0 {
        tcp_flags & !TCP_FLAG_FIN
    } else {
        tcp_flags
    };
    let verdict = if fin && conntrack.state == CONNTRACK_STATE_TCP_FIN_WAIT {
        ConntrackVerdict::Allow(conntrack.with_last_seen_ns(now_ns))
    } else if reverse {
        conntrack.advance_reverse(tcp_flags, now_ns)
    } else {
        conntrack.advance_forward(tcp_flags, now_ns)
    };

    let ConntrackVerdict::Allow(mut updated) = verdict else {
        return verdict;
    };

    // Conntrack can forward traffic as soon as the backend sends SYN-ACK. Give the
    // translation the established idle timeout once the client acknowledges that reply.
    if !handshake_complete(updated.flags) {
        let handshake_flags = tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK);
        if reverse && handshake_flags == (TCP_FLAG_SYN | TCP_FLAG_ACK) {
            updated.flags |= BACKEND_SENT_SYN_ACK;
        } else if !reverse
            && handshake_flags == TCP_FLAG_ACK
            && updated.flags & BACKEND_SENT_SYN_ACK != 0
        {
            updated.flags |= CLIENT_ACKED_SYN_ACK;
        }
    }

    if reverse && fin {
        updated.flags |= BACKEND_SENT_FIN;
    }
    ConntrackVerdict::Allow(updated)
}

/// A delayed client packet has the same addresses and ports as the new connection. During
/// setup its ACK must match the new backend's SYN. A reset must refer to client sequence
/// space seen on this translation, since accepting it immediately releases the client index.
#[inline(always)]
fn belongs_to_client_stream(sequences: &TcpSequences, flags: u8, tcp: &TcpSegment) -> bool {
    let within_client_stream = !sequence_after(sequences.client_acknowledged, tcp.sequence)
        && !sequence_after(tcp.sequence, sequences.client_sent);
    if tcp.flags & TCP_FLAG_RST != 0 {
        return within_client_stream;
    }

    if handshake_complete(flags) || tcp.flags & TCP_FLAG_ACK == 0 {
        return true;
    }

    if flags & BACKEND_SENT_SYN_ACK == 0 {
        return within_client_stream;
    }

    tracks_backend_ack(sequences, flags, tcp)
}

/// A valid cumulative ACK can cover any part of the backend's outstanding data.
#[inline(always)]
fn tracks_backend_ack(sequences: &TcpSequences, flags: u8, tcp: &TcpSegment) -> bool {
    flags & BACKEND_SENT_SYN_ACK != 0
        && tcp.flags & TCP_FLAG_ACK != 0
        && !sequence_after(sequences.backend_acknowledged, tcp.acknowledgment)
        && !sequence_after(tcp.acknowledgment, sequences.backend_sent)
}

/// Compare two positions within a TCP window, including when sequence numbers wrap.
#[inline(always)]
fn sequence_after(sequence: u32, previous: u32) -> bool {
    sequence.wrapping_sub(previous) as i32 > 0
}

/// The backend's cumulative ACK advances the client sequence even when data arrived out of order.
#[inline(always)]
fn observe_backend(sequences: &mut TcpSequences, flags: u8, tcp: &TcpSegment) {
    if tcp.flags & TCP_FLAG_ACK == 0 {
        return;
    }

    let syn = tcp.flags & TCP_FLAG_SYN != 0;
    let fin = tcp.flags & TCP_FLAG_FIN != 0;
    let end = tcp
        .sequence
        .wrapping_add(tcp.payload_len)
        .wrapping_add(u32::from(syn || fin));
    if syn && flags & BACKEND_SENT_SYN_ACK == 0 {
        sequences.backend_acknowledged = tcp.sequence.wrapping_add(1);
        sequences.backend_sent = end;
    } else if sequence_after(end, sequences.backend_sent) {
        sequences.backend_sent = end;
    }

    if sequence_after(tcp.acknowledgment, sequences.client_acknowledged) {
        sequences.client_acknowledged = tcp.acknowledgment;
    }

    if sequence_after(sequences.client_acknowledged, sequences.client_sent) {
        sequences.client_sent = sequences.client_acknowledged;
    }
}

/// Keep track of data and FINs that the backend can acknowledge on this connection.
#[inline(always)]
fn observe_client(sequences: &mut TcpSequences, flags: &mut u8, tcp: &TcpSegment) {
    let acknowledges_backend = tracks_backend_ack(sequences, *flags, tcp);
    if acknowledges_backend {
        sequences.backend_acknowledged = tcp.acknowledgment;
    }

    let data_end = tcp.sequence.wrapping_add(tcp.payload_len);
    if tcp.payload_len != 0
        && (acknowledges_backend || !sequence_after(tcp.sequence, sequences.client_sent))
        && sequence_after(data_end, sequences.client_sent)
    {
        sequences.client_sent = data_end;
    }

    if tcp.flags & (TCP_FLAG_FIN | TCP_FLAG_RST) == TCP_FLAG_FIN
        && *flags & CLIENT_FIN_ACKNOWLEDGED == 0
    {
        let fin_end = data_end.wrapping_add(1);

        // Prefer a FIN following known data over a delayed FIN from an unrelated sequence.
        if data_end == sequences.client_sent {
            sequences.client_sent = fin_end;
            sequences.client_fin_end = fin_end;
            *flags |= CLIENT_FIN_PENDING;
        } else if *flags & CLIENT_FIN_PENDING == 0
            && !sequence_after(sequences.client_acknowledged, fin_end)
        {
            sequences.client_fin_end = fin_end;
            *flags |= CLIENT_FIN_PENDING;
        }
    }
}
