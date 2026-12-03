//! The client index finds an assignment on ingress. The translated tuple finds
//! the same assignment on reply. Only the reverse record owns connection state.
//! It stays in the map after close to keep late replies away from new clients.

use core::ptr::addr_of_mut;

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use super::flow_events as events;
pub use super::flow_keys::reuse_delay;
use super::flow_keys::{
    ClientFlow, FlowIndex, FlowRecord, FlowTarget, TcpSegment, TcpSequences, TranslatedPort,
    FLOW_LIVE, FLOW_RECLAIMING, FLOW_RETIRED, FLOW_RETIRING, TCP_CLOSE_GRACE_NS, TCP_IDLE_NS,
    TCP_OPENING_IDLE_NS, UDP_IDLE_NS,
};
use super::transport::{advance_transport, both_finished, handshake_complete, TCP_PROTOCOL};
use mantissa_ebpf::lb::{ConntrackMetadata, ConntrackVerdict};

use super::ports::{release_port, reserve_exact, reserve_port};

const CAPACITY: usize = 8192;
// Non-preallocated hash maps defer freeing a removed value until BPF readers exit.
const SPARSE_MAP_FLAGS: usize = BPF_F_NO_PREALLOC as usize;

#[btf_map]
static FLOW_CLIENTS: HashMap<ClientFlow, FlowIndex, CAPACITY, SPARSE_MAP_FLAGS> = HashMap::new();

#[btf_map]
static FLOW_PORTS: HashMap<TranslatedPort, FlowRecord, CAPACITY, SPARSE_MAP_FLAGS> = HashMap::new();

// BPF_NOEXIST returns EEXIST when another packet owns the key.
const KEY_EXISTS: i32 = -17;

/// Identifies the client and the specific allocation validated for one backend reply.
pub struct FlowOwner {
    pub client: ClientFlow,
    pub issued_at_ns: u64,
    pub public_port: u16,
}

/// Look up the backend and port saved by the first request. The caller only reads
/// discovery's current backend table when this lookup has no live assignment.
#[inline(never)]
pub fn lookup_assignment(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64) -> u64 {
    let Some(index) = (unsafe { FLOW_CLIENTS.get(client) }) else {
        return 0;
    };
    use_assignment(client, index, target, now_ns)
}

/// Try the client's original port before drawing from the publisher's private address.
/// The reverse map owns each translated tuple until its reuse deadline has passed.
/// Inline the allocator so its port search fits on the ingress classifier's BPF stack.
#[inline(always)]
pub fn allocate(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64) -> u64 {
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client) } {
        return use_assignment(client, index, target, now_ns);
    }

    let preferred = u16::from_be(client.client_port);
    if let Some(number) = reserve_port(&mut target.index.port, preferred) {
        target.index.port.source_port = number.to_be();
        let idle_ns = idle_timeout(target.index.port.protocol, 0);
        if claim_candidate(client, target, now_ns, idle_ns) {
            return now_ns;
        }
    }

    lookup_assignment(client, target, now_ns)
}

/// Keep the shorter TCP idle timeout until the backend and client complete the handshake.
#[inline(always)]
const fn idle_timeout(protocol: u8, transport_flags: u8) -> u64 {
    if protocol != TCP_PROTOCOL {
        return UDP_IDLE_NS;
    }
    if !handshake_complete(transport_flags) {
        return TCP_OPENING_IDLE_NS;
    }
    TCP_IDLE_NS
}

/// Test a single candidate under the same ownership rules as the production port search.
#[inline(never)]
pub fn claim_flow(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64, idle_ns: u64) -> u64 {
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client) } {
        return use_assignment(client, index, target, now_ns);
    }

    if reserve_exact(&target.index.port) && claim_candidate(client, target, now_ns, idle_ns) {
        return now_ns;
    }

    lookup_assignment(client, target, now_ns)
}

/// Save the reverse record before publishing the client index. The backend can
/// reply as soon as the request leaves ingress, so both lookups must be ready.
#[allow(
    clippy::needless_borrows_for_generic_args,
    reason = "map inserts use the existing key and value storage to limit BPF stack usage"
)]
#[inline(never)]
fn claim_candidate(
    client: &ClientFlow,
    target: &mut FlowTarget,
    now_ns: u64,
    idle_ns: u64,
) -> bool {
    let Some(conntrack) =
        ConntrackMetadata::begin_flow(target.index.port.protocol, target.tcp.flags, now_ns)
    else {
        release_port(&target.index.port);
        return false;
    };

    match insert_translation(client, target, now_ns, idle_ns, conntrack) {
        Ok(()) => {}
        Err(KEY_EXISTS) => {
            // The reverse map owns this port. Keep its bit set until that record is removed.
            events::record(events::PORT_SEARCH_CONTENTION);
            return false;
        }
        Err(_) => {
            release_port(&target.index.port);
            events::record(events::FLOW_MAP_INSERT_FAILURE);
            return false;
        }
    }

    target.index.issued_at_ns = now_ns;
    match FLOW_CLIENTS.insert(client, &target.index, BPF_NOEXIST as u64) {
        Ok(()) => {
            if target.index.port.family == 4 {
                events::record(events::CREATE_V4);
            } else {
                events::record(events::CREATE_V6);
            }
            return true;
        }
        Err(KEY_EXISTS) => {}
        Err(_) => events::record(events::FLOW_MAP_INSERT_FAILURE),
    }

    // Only this invocation can publish the candidate. A failed insert leaves
    // no forward index for it, so no packet can use it or start its retirement.
    remove_port(&target.index.port);
    false
}

/// Build the reverse record in its own BPF stack frame. Port cleanup can then use that
/// stack space after this call returns if either map rejects the new connection.
#[inline(never)]
fn insert_translation(
    client: &ClientFlow,
    target: &FlowTarget,
    now_ns: u64,
    idle_ns: u64,
    conntrack: ConntrackMetadata,
) -> Result<(), i32> {
    let translation = FlowRecord {
        lock: bpf_spin_lock { val: 0 },
        state: FLOW_LIVE,
        issued_at_ns: now_ns,
        deadline_ns: now_ns.saturating_add(idle_ns),
        client: *client,
        backend_mac: target.backend_mac,
        public_port: target.public_port,
        transport_state: conntrack.state,
        transport_flags: conntrack.flags,
        padding: [0; 2],
        client_initial_sequence: target.tcp.sequence,
        sequences: TcpSequences {
            client_acknowledged: target.tcp.sequence,
            client_sent: target
                .tcp
                .sequence
                .wrapping_add(1)
                .wrapping_add(target.tcp.payload_len),
            ..TcpSequences::default()
        },
        tail_padding: [0; 4],
    };
    FLOW_PORTS.insert(target.index.port, translation, BPF_NOEXIST as u64)
}

/// Recover the saved backend and source port. A later packet must pass conntrack
/// before it can renew the deadline.
#[allow(
    clippy::needless_borrows_for_generic_args,
    reason = "the map lookup can use the port key directly from the saved index"
)]
#[inline(always)]
fn use_assignment(
    client: &ClientFlow,
    index: &FlowIndex,
    target: &mut FlowTarget,
    now_ns: u64,
) -> u64 {
    let Some(record) = FLOW_PORTS.get_ptr_mut(&index.port) else {
        return 0;
    };
    if unsafe { (*record).client != *client || (*record).issued_at_ns != index.issued_at_ns } {
        return 0;
    }

    let opening_syn = index.port.protocol == TCP_PROTOCOL && target.tcp.opens_connection();

    // A client can reconnect with the same address and port before the old close deadline.
    // Only the packet that starts retirement may remove the old client index. Its reverse
    // tuple remains reserved so that delayed backend replies cannot reach the replacement.
    if opening_syn && unsafe { (*record).client_initial_sequence } != target.tcp.sequence {
        let retiring = unsafe {
            let record_lock = addr_of_mut!((*record).lock);
            lock(record_lock);
            let closed = both_finished((*record).transport_flags);
            let retiring =
                (*record).state == FLOW_LIVE && (closed || now_ns >= (*record).deadline_ns);
            if retiring {
                (*record).state = FLOW_RETIRING;
                (*record).deadline_ns = now_ns.saturating_add(reuse_delay(TCP_PROTOCOL));
            }
            unlock(record_lock);
            retiring
        };
        if retiring {
            unsafe { finish_retirement(record, &index.port) };
            return 0;
        }
    }

    if !unsafe { is_live(record, now_ns) } {
        return 0;
    }

    target.index = *index;
    target.backend_mac = unsafe { (*record).backend_mac };
    index.issued_at_ns
}

/// Read the reply's owner before checking the current publication and source rule.
/// The packet cannot refresh the flow until both checks have passed.
#[inline(never)]
pub fn reply_owner(port: &TranslatedPort, now_ns: u64) -> Option<FlowOwner> {
    let record = FLOW_PORTS.get_ptr_mut(port)?;
    let issued_at_ns = unsafe { (*record).issued_at_ns };
    if !unsafe { index_names_record(record, port) && is_live(record, now_ns) } {
        return None;
    }

    Some(FlowOwner {
        client: unsafe { (*record).client },
        issued_at_ns,
        public_port: unsafe { (*record).public_port },
    })
}

/// Check if the client index still owns this exact reverse tuple.
#[allow(
    clippy::needless_borrows_for_generic_args,
    reason = "the map lookup can use the client key directly from the reverse record"
)]
#[inline(always)]
unsafe fn index_names_record(record: *mut FlowRecord, port: &TranslatedPort) -> bool {
    FLOW_CLIENTS
        .get(&(*record).client)
        .is_some_and(|index| index.port == *port && index.issued_at_ns == (*record).issued_at_ns)
}

/// Read the deadline under the same lock used to advance or retire the flow.
#[inline(always)]
unsafe fn is_live(record: *mut FlowRecord, now_ns: u64) -> bool {
    let record_lock = addr_of_mut!((*record).lock);
    lock(record_lock);
    let live = (*record).state == FLOW_LIVE && now_ns < (*record).deadline_ns;
    unlock(record_lock);
    live
}

/// Apply the packet to the one conntrack record shared by ingress and egress.
/// Holding the lock prevents an update from losing a close observed by the other hook.
#[inline(never)]
pub fn advance_flow(
    port: &TranslatedPort,
    issued_at_ns: u64,
    now_ns: u64,
    tcp: &TcpSegment,
    reverse: bool,
) -> bool {
    let Some(record) = FLOW_PORTS.get_ptr_mut(port) else {
        return false;
    };
    if unsafe { (*record).issued_at_ns } != issued_at_ns {
        return false;
    }

    let reuse_ns = reuse_delay(port.protocol);
    let verdict = unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);
        if (*record).state != FLOW_LIVE || now_ns >= (*record).deadline_ns {
            unlock(record_lock);
            return false;
        }

        let conntrack = ConntrackMetadata {
            last_seen_ns: 0,
            protocol: port.protocol,
            state: (*record).transport_state,
            flags: (*record).transport_flags,
            _pad: [0; 5],
        };
        let verdict = advance_transport(
            &mut (*record).sequences,
            (*record).client_initial_sequence,
            conntrack,
            tcp,
            now_ns,
            reverse,
        );
        match verdict {
            ConntrackVerdict::Allow(updated) => {
                (*record).transport_state = updated.state;
                (*record).transport_flags = updated.flags;

                if !both_finished(updated.flags) {
                    let idle_ns = idle_timeout(port.protocol, updated.flags);
                    (*record).deadline_ns =
                        (*record).deadline_ns.max(now_ns.saturating_add(idle_ns));
                } else if !both_finished(conntrack.flags) {
                    // Both peers have sent FIN. Keep the translation long enough for the final
                    // ACK and retransmits, then let the reclaimer start the port reuse delay.
                    (*record).deadline_ns = now_ns.saturating_add(TCP_CLOSE_GRACE_NS);
                }
            }
            ConntrackVerdict::AllowAndRemove(_) | ConntrackVerdict::Remove => {
                (*record).state = FLOW_RETIRING;
                (*record).deadline_ns = now_ns.saturating_add(reuse_ns);
            }
            ConntrackVerdict::Reject => {}
        }
        unlock(record_lock);
        verdict
    };

    match verdict {
        ConntrackVerdict::Allow(_) => true,
        ConntrackVerdict::AllowAndRemove(_) => {
            unsafe { finish_retirement(record, port) };
            true
        }
        ConntrackVerdict::Remove => {
            unsafe { finish_retirement(record, port) };
            false
        }
        ConntrackVerdict::Reject => {
            events::record(events::INVALID_TRANSITION);
            false
        }
    }
}

/// Stop forwarding when the publication or selected backend disappears. Check
/// the allocation timestamp so a delayed cleanup request cannot retire its replacement.
#[inline(never)]
pub fn retire_flow(port: &TranslatedPort, issued_at_ns: u64, now_ns: u64) {
    let Some(record) = FLOW_PORTS.get_ptr_mut(port) else {
        return;
    };
    if unsafe { (*record).issued_at_ns != issued_at_ns || !index_names_record(record, port) } {
        return;
    }

    let deadline = now_ns.saturating_add(reuse_delay(port.protocol));
    let retiring = unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);
        let retiring = (*record).state == FLOW_LIVE;
        if retiring {
            (*record).state = FLOW_RETIRING;
            (*record).deadline_ns = deadline;
        }
        unlock(record_lock);
        retiring
    };
    if retiring {
        unsafe { finish_retirement(record, port) };
    }
}

/// Release the client index once so a new connection can use the same original
/// tuple. The reverse tuple stays reserved until reclamation after the reuse delay.
#[allow(
    clippy::needless_borrows_for_generic_args,
    reason = "map removal can use the client key directly from the reverse record"
)]
#[inline(always)]
unsafe fn finish_retirement(record: *mut FlowRecord, port: &TranslatedPort) {
    // FLOW_RETIRING gives this call sole responsibility for deleting the index.
    // Reclamation waits for FLOW_RETIRED, so it cannot delete it a second time.
    let _ = FLOW_CLIENTS.remove(&(*record).client);
    let record_lock = addr_of_mut!((*record).lock);
    lock(record_lock);
    (*record).state = FLOW_RETIRED;
    unlock(record_lock);

    if port.family == 4 {
        events::record(events::RETIRE_V4);
    } else {
        events::record(events::RETIRE_V6);
    }
}

/// Retire an expired live flow, then release its port once the reuse delay has passed.
#[inline(always)]
pub fn reclaim_port(port: &TranslatedPort, now_ns: u64, reuse_delay_ns: u64) -> bool {
    let Some(record) = FLOW_PORTS.get_ptr_mut(port) else {
        return false;
    };
    let published = unsafe { index_names_record(record, port) };

    // An unpublished claim is still owned by the packet that is installing it.
    let retiring = unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);
        let expired = published && (*record).state == FLOW_LIVE && now_ns >= (*record).deadline_ns;
        if expired {
            (*record).deadline_ns = (*record).deadline_ns.saturating_add(reuse_delay_ns);
            (*record).state = FLOW_RETIRING;
        }
        unlock(record_lock);
        expired
    };
    if retiring {
        unsafe { finish_retirement(record, port) };
    }

    let reusable = unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);
        let reusable = (*record).state == FLOW_RETIRED && now_ns >= (*record).deadline_ns;
        if reusable {
            (*record).state = FLOW_RECLAIMING;
        }
        unlock(record_lock);
        reusable
    };
    if !reusable || !remove_port(port) {
        return false;
    }

    events::record(events::PORT_RECLAIMED);
    true
}

/// Return the bitmap slot only after deleting the record that owns it.
#[inline(always)]
fn remove_port(port: &TranslatedPort) -> bool {
    if FLOW_PORTS.remove(port).is_err() {
        return false;
    }

    release_port(port);
    true
}
