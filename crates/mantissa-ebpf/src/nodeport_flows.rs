//! The client index finds an assignment on ingress. The translated tuple finds
//! the same assignment on reply. Only the reverse record owns connection state.
//! It stays in the map after close to keep late replies away from new clients.

use core::{ffi::c_void, ptr::addr_of_mut};

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_get_prandom_u32, bpf_loop, bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use crate::lb::{ConntrackMetadata, ConntrackVerdict};
use crate::nodeport_flow_events as events;
use crate::nodeport_flow_keys::{
    ClientFlow, FlowIndex, FlowTarget, TranslatedPort, FIRST_SOURCE_PORT, TCP_IDLE_NS, UDP_IDLE_NS,
};

/// Holds exclusive ownership of a translated port until the reuse delay ends.
/// The lock serializes packet state changes with expiry and publication withdrawal.
#[repr(C)]
struct Translation {
    lock: bpf_spin_lock,
    state: u32,
    issued_at_ns: u64,
    deadline_ns: u64,
    client: ClientFlow,
    backend_mac: [u8; 6],
    public_port: u16,
    transport_state: u8,
    transport_flags: u8,
    padding: [u8; 6],
}

const LIVE: u32 = 0;
const RETIRING: u32 = 1;
const RETIRED: u32 = 2;
const RECLAIMING: u32 = 3;

const CAPACITY: usize = 8192;
// Non-preallocated hash maps defer freeing a removed value until BPF readers exit.
const SPARSE_MAP_FLAGS: usize = BPF_F_NO_PREALLOC as usize;

#[btf_map]
static FLOW_CLIENTS: HashMap<ClientFlow, FlowIndex, CAPACITY, SPARSE_MAP_FLAGS> = HashMap::new();

#[btf_map]
static FLOW_PORTS: HashMap<TranslatedPort, Translation, CAPACITY, SPARSE_MAP_FLAGS> =
    HashMap::new();

// BPF_NOEXIST returns EEXIST when another packet owns the key.
const KEY_EXISTS: i32 = -17;

const SOURCE_PORT_COUNT: u32 = u16::MAX as u32 + 1 - FIRST_SOURCE_PORT as u32;
const PORT_ATTEMPTS: u32 = 32;
// The stride spreads nearby retries and shares no factors with the port range.
const PORT_SEARCH_STRIDE: u32 = 1009;

/// Identifies the client and the specific allocation validated for one backend reply.
pub struct FlowOwner {
    pub client: ClientFlow,
    pub issued_at_ns: u64,
    pub public_port: u16,
}

/// Carries the data for one port search and records the first successful assignment.
struct PortSearch<'a> {
    client: &'a ClientFlow,
    target: &'a mut FlowTarget,
    start: u32,
    now_ns: u64,
    idle_ns: u64,
    tcp_flags: u8,
    allocation: u64,
}

/// Look up the backend and port saved by the first request. The caller only reads
/// discovery's current backend table when this lookup has no live assignment.
#[inline(never)]
pub fn lookup_assignment(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64) -> u64 {
    find_winner(client, target, now_ns)
}

/// Try the client's original port before drawing from the publisher's private address.
/// The reverse map owns each translated tuple until its reuse deadline has passed.
#[inline(never)]
pub fn allocate(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64, tcp_flags: u8) -> u64 {
    let port = &target.index.port;
    let idle_ns = idle_timeout(port.protocol);
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client) } {
        return use_assignment(client, index, target, now_ns);
    }

    let mut search = PortSearch {
        client,
        target,
        start: unsafe { bpf_get_prandom_u32() } % SOURCE_PORT_COUNT,
        now_ns,
        idle_ns,
        tcp_flags,
        allocation: 0,
    };

    // A busy destination must not keep the classifier searching indefinitely.
    // The limit is per request, and each search can start anywhere in the port range.
    unsafe {
        bpf_loop(
            PORT_ATTEMPTS + 1,
            try_source_port as *mut c_void,
            (&raw mut search).cast(),
            0,
        );
    }

    if search.allocation != 0 {
        return search.allocation;
    }

    find_winner(client, search.target, now_ns)
}

/// Try one port and stop as soon as the client has a complete assignment.
unsafe extern "C" fn try_source_port(offset: u32, context: *mut c_void) -> i64 {
    // The kernel calls this function while the search state is on the caller's stack.
    let search = unsafe { &mut *context.cast::<PortSearch<'_>>() };
    let preferred = u16::from_be(search.client.client_port);
    if offset == 0 && preferred >= FIRST_SOURCE_PORT {
        search.target.index.port.source_port = search.client.client_port;
    } else {
        let slot = (search.start + offset * PORT_SEARCH_STRIDE) % SOURCE_PORT_COUNT;
        search.target.index.port.source_port = (FIRST_SOURCE_PORT + slot as u16).to_be();
    }

    match claim_candidate(
        search.client,
        search.target,
        search.now_ns,
        search.idle_ns,
        search.tcp_flags,
    ) {
        PortClaim::Claimed => {
            search.allocation = search.now_ns;
            1
        }
        PortClaim::PortInUse => 0,
        PortClaim::ClientIndexUnavailable | PortClaim::Rejected => 1,
    }
}

/// Give idle TCP connections more time to resume before reclamation than UDP exchanges.
#[inline(always)]
const fn idle_timeout(protocol: u8) -> u64 {
    if protocol == 6 {
        TCP_IDLE_NS
    } else {
        UDP_IDLE_NS
    }
}

/// Keep the translated tuple unavailable while delayed packets may still arrive.
#[inline(always)]
pub const fn reuse_delay(protocol: u8) -> u64 {
    if protocol == 6 {
        240_000_000_000
    } else {
        120_000_000_000
    }
}

/// Test a single candidate under the same ownership rules as the production port search.
#[inline(never)]
pub fn claim_flow(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64, idle_ns: u64) -> u64 {
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client) } {
        return use_assignment(client, index, target, now_ns);
    }

    if matches!(
        claim_candidate(client, target, now_ns, idle_ns, 0),
        PortClaim::Claimed
    ) {
        return now_ns;
    }
    find_winner(client, target, now_ns)
}

/// Tells the port search whether trying another port could help.
enum PortClaim {
    Claimed,
    PortInUse,
    ClientIndexUnavailable,
    Rejected,
}

/// Save the reverse record before publishing the client index. The backend can
/// reply as soon as the request leaves ingress, so both lookups must be ready.
#[inline(never)]
fn claim_candidate(
    client: &ClientFlow,
    target: &mut FlowTarget,
    now_ns: u64,
    idle_ns: u64,
    tcp_flags: u8,
) -> PortClaim {
    let Some(conntrack) =
        ConntrackMetadata::begin_flow(target.index.port.protocol, tcp_flags, now_ns)
    else {
        return PortClaim::Rejected;
    };
    let translation = Translation {
        lock: bpf_spin_lock { val: 0 },
        state: LIVE,
        issued_at_ns: now_ns,
        deadline_ns: now_ns.saturating_add(idle_ns),
        client: *client,
        backend_mac: target.backend_mac,
        public_port: target.public_port,
        transport_state: conntrack.state,
        transport_flags: conntrack.flags,
        padding: [0; 6],
    };
    match FLOW_PORTS.insert(&target.index.port, &translation, BPF_NOEXIST as u64) {
        Ok(()) => {}
        Err(KEY_EXISTS) => return PortClaim::PortInUse,
        Err(_) => {
            events::record(events::FLOW_MAP_INSERT_FAILURE);
            return PortClaim::Rejected;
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
            return PortClaim::Claimed;
        }
        Err(KEY_EXISTS) => {}
        Err(_) => events::record(events::FLOW_MAP_INSERT_FAILURE),
    }

    // Only this invocation can publish the candidate. A failed insert leaves
    // no forward index for it, so no packet can use it or start its retirement.
    let _ = FLOW_PORTS.remove(&target.index.port);
    PortClaim::ClientIndexUnavailable
}

/// Recover the winning assignment when two packets try to open the same client flow.
#[inline(always)]
fn find_winner(client: &ClientFlow, target: &mut FlowTarget, now_ns: u64) -> u64 {
    let Some(index) = (unsafe { FLOW_CLIENTS.get(client) }) else {
        return 0;
    };
    use_assignment(client, index, target, now_ns)
}

/// Recover the saved backend and source port. A later packet must pass conntrack
/// before it can renew the deadline.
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
#[inline(always)]
unsafe fn index_names_record(record: *mut Translation, port: &TranslatedPort) -> bool {
    FLOW_CLIENTS
        .get(&(*record).client)
        .is_some_and(|index| index.port == *port && index.issued_at_ns == (*record).issued_at_ns)
}

/// Read the deadline under the same lock used to advance or retire the flow.
#[inline(always)]
unsafe fn is_live(record: *mut Translation, now_ns: u64) -> bool {
    let record_lock = addr_of_mut!((*record).lock);
    lock(record_lock);
    let live = (*record).state == LIVE && now_ns < (*record).deadline_ns;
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
    tcp_flags: u8,
    reverse: bool,
) -> bool {
    let Some(record) = FLOW_PORTS.get_ptr_mut(port) else {
        return false;
    };
    if unsafe { (*record).issued_at_ns } != issued_at_ns {
        return false;
    }

    let idle_ns = idle_timeout(port.protocol);
    let reuse_ns = reuse_delay(port.protocol);
    let verdict = unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);
        if (*record).state != LIVE || now_ns >= (*record).deadline_ns {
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
        let verdict = if reverse {
            conntrack.advance_reverse(tcp_flags, now_ns)
        } else {
            conntrack.advance_forward(tcp_flags, now_ns)
        };
        match verdict {
            ConntrackVerdict::Allow(updated) => {
                (*record).transport_state = updated.state;
                (*record).transport_flags = updated.flags;
                (*record).deadline_ns = (*record).deadline_ns.max(now_ns.saturating_add(idle_ns));
            }
            ConntrackVerdict::AllowAndRemove(_) | ConntrackVerdict::Remove => {
                (*record).state = RETIRING;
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

/// Stop delivering traffic for this allocation when its publication is withdrawn.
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
        let retiring = (*record).state == LIVE;
        if retiring {
            (*record).state = RETIRING;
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
#[inline(always)]
unsafe fn finish_retirement(record: *mut Translation, port: &TranslatedPort) {
    // RETIRING gives this call sole responsibility for deleting the index.
    // Reclamation waits for RETIRED, so it cannot delete it a second time.
    let _ = FLOW_CLIENTS.remove(&(*record).client);
    let record_lock = addr_of_mut!((*record).lock);
    lock(record_lock);
    (*record).state = RETIRED;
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
        let expired = published && (*record).state == LIVE && now_ns >= (*record).deadline_ns;
        if expired {
            (*record).deadline_ns = (*record).deadline_ns.saturating_add(reuse_delay_ns);
            (*record).state = RETIRING;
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
        let reusable = (*record).state == RETIRED && now_ns >= (*record).deadline_ns;
        if reusable {
            (*record).state = RECLAIMING;
        }
        unlock(record_lock);
        reusable
    };
    reusable && FLOW_PORTS.remove(port).is_ok()
}
