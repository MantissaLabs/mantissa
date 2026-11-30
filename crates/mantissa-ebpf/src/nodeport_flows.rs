//! A live assignment has two ownership records. The original client flow points to its
//! assigned port, and the port points back to the client. Both records carry the allocation
//! timestamp so an old record cannot validate a port that has since been reassigned.
//! Ownership lives outside the connection tracking caches so losing a cache entry cannot
//! release a port while a backend reply is still in flight.

use core::{ffi::c_void, ptr::addr_of_mut};

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_loop, bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use crate::nodeport_flow_keys::{
    ClientFlow, FlowIndex, PortPool, PortPoolKey, TranslatedPort, PORTS_PER_POOL, PORT_REUSE_NS,
    TCP_IDLE_NS, UDP_IDLE_NS,
};

/// Holds exclusive ownership of a translated port until the reuse delay ends.
/// The index and addresses are immutable. The lock protects the deadline and retirement.
#[repr(C)]
struct Translation {
    lock: bpf_spin_lock,
    retired: u32,
    issued_at_ns: u64,
    deadline_ns: u64,
    client: ClientFlow,
    vip: [u8; 16],
}

const CAPACITY: usize = 8192;
// Non-preallocated hash maps defer freeing a removed value until BPF readers exit.
const SPARSE_MAP_FLAGS: usize = BPF_F_NO_PREALLOC as usize;

#[btf_map]
static FLOW_CLIENTS: HashMap<ClientFlow, FlowIndex, CAPACITY, SPARSE_MAP_FLAGS> = HashMap::new();

#[btf_map]
static FLOW_PORTS: HashMap<TranslatedPort, Translation, CAPACITY, SPARSE_MAP_FLAGS> =
    HashMap::new();

#[btf_map]
static NODEPORT_PORT_POOLS: HashMap<PortPoolKey, PortPool, 2048, SPARSE_MAP_FLAGS> = HashMap::new();

/// Identifies the client and the specific allocation validated for one backend reply.
pub struct FlowOwner {
    pub client: ClientFlow,
    pub issued_at_ns: u64,
}

/// Carries the data for one port search and records the first successful assignment.
struct PortSearch<'a> {
    client: &'a ClientFlow,
    port: TranslatedPort,
    vip: &'a [u8; 16],
    pool: &'a PortPool,
    start: usize,
    now_ns: u64,
    idle_ns: u64,
    allocation: u64,
}

/// Reuse the client's assignment or look for a free port in the publisher's pool.
/// Start at a slot derived from the client so new flows spread across the held ports.
#[inline(never)]
pub fn allocate(
    client: &ClientFlow,
    port: &mut TranslatedPort,
    vip: &[u8; 16],
    now_ns: u64,
    allow_new: bool,
) -> u64 {
    let idle_ns = idle_timeout(port.protocol);
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client).copied() } {
        return use_assignment(client, &index, port, now_ns, idle_ns);
    }

    if !allow_new {
        return 0;
    }

    let key = PortPoolKey {
        overlay_ifindex: port.overlay_ifindex,
        protocol: port.protocol,
        family: port.family,
        padding: [0; 2],
    };
    let Some(pool) = (unsafe { NODEPORT_PORT_POOLS.get(key) }) else {
        return 0;
    };

    // Convert from wire order so nearby client ports do not all start at the same slot.
    let client_port = usize::from(u16::from_be(client.client_port));
    let start = (client_port ^ usize::from(client.client_ip[15])) % PORTS_PER_POOL;

    let mut search = PortSearch {
        client,
        port: *port,
        vip,
        pool,
        start,
        now_ns,
        idle_ns,
        allocation: 0,
    };

    // The kernel verifies the callback on its own. Checking all 64 attempts inside
    // the ingress classifier would exceed the verifier's instruction limit.
    unsafe {
        bpf_loop(
            PORTS_PER_POOL as u32,
            try_pool_port as *mut c_void,
            (&raw mut search).cast(),
            0,
        );
    }

    port.source_port = search.port.source_port;
    search.allocation
}

/// Try one slot, wrapping around so clients that start at the same slot can still
/// use every port. Tell the kernel to stop as soon as the client has an assignment.
unsafe extern "C" fn try_pool_port(offset: u32, context: *mut c_void) -> i64 {
    // The kernel calls this function while the search state is on the caller's stack.
    let search = unsafe { &mut *context.cast::<PortSearch<'_>>() };
    let slot = (search.start + offset as usize) % PORTS_PER_POOL;
    let mut candidate = TranslatedPort {
        source_port: search.pool.ports[slot],
        ..search.port
    };

    let allocation = claim_flow(
        search.client,
        &mut candidate,
        search.vip,
        search.now_ns,
        search.idle_ns,
    );
    if allocation == 0 {
        return 0;
    }

    search.port.source_port = candidate.source_port;
    search.allocation = allocation;
    1
}

/// Recognize replies addressed to the overlay's host-access pool. If the socket is still
/// held but the flow is gone, the reply hook can discard the packet without affecting host sockets.
#[inline(never)]
pub fn pool_contains(port: &TranslatedPort, address: &[u8; 16]) -> bool {
    let key = PortPoolKey {
        overlay_ifindex: port.overlay_ifindex,
        protocol: port.protocol,
        family: port.family,
        padding: [0; 2],
    };
    let Some(pool) = (unsafe { NODEPORT_PORT_POOLS.get(key) }) else {
        return false;
    };
    pool.address == *address && pool.ports.contains(&port.source_port)
}

/// Give idle TCP connections more time to resume before reclamation than UDP exchanges.
#[inline(always)]
pub const fn idle_timeout(protocol: u8) -> u64 {
    if protocol == 6 {
        TCP_IDLE_NS
    } else {
        UDP_IDLE_NS
    }
}

/// Claim a candidate port, then publish the client's lookup entry. Insert-if-absent prevents
/// two clients from claiming the same port or two first packets from assigning one client twice.
#[inline(never)]
pub fn claim_flow(
    client: &ClientFlow,
    candidate: &mut TranslatedPort,
    vip: &[u8; 16],
    now_ns: u64,
    idle_ns: u64,
) -> u64 {
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client).copied() } {
        return use_assignment(client, &index, candidate, now_ns, idle_ns);
    }

    let translation = Translation {
        lock: bpf_spin_lock { val: 0 },
        retired: 0,
        issued_at_ns: now_ns,
        deadline_ns: now_ns.saturating_add(idle_ns),
        client: *client,
        vip: *vip,
    };
    if FLOW_PORTS
        .insert(*candidate, &translation, BPF_NOEXIST as u64)
        .is_err()
    {
        return find_winner(client, candidate, now_ns, idle_ns);
    }

    let index = FlowIndex {
        issued_at_ns: now_ns,
        port: *candidate,
        padding: [0; 4],
    };
    if FLOW_CLIENTS
        .insert(client, index, BPF_NOEXIST as u64)
        .is_ok()
    {
        return now_ns;
    }

    // This invocation owns the unpublished candidate. It can be reclaimed immediately because
    // a failed forward insert leaves no packet that can reference the candidate.
    if let Some(record) = FLOW_PORTS.get_ptr_mut(*candidate) {
        unsafe {
            let record_lock = addr_of_mut!((*record).lock);
            lock(record_lock);
            if (*record).issued_at_ns == now_ns {
                (*record).deadline_ns = now_ns;
                (*record).retired = 1;
            }
            unlock(record_lock);
        }
    }

    find_winner(client, candidate, now_ns, idle_ns)
}

/// Recover the winning assignment after an insert collision so concurrent packets for the
/// same client can use one port. A collision with another client leaves this lookup empty.
#[inline(always)]
fn find_winner(client: &ClientFlow, port: &mut TranslatedPort, now_ns: u64, idle_ns: u64) -> u64 {
    let Some(index) = (unsafe { FLOW_CLIENTS.get(client).copied() }) else {
        return 0;
    };
    use_assignment(client, &index, port, now_ns, idle_ns)
}

/// Verify and renew the port named by the client index. A stale index is unsafe once the
/// port's allocation timestamp or client has changed.
#[inline(always)]
fn use_assignment(
    client: &ClientFlow,
    index: &FlowIndex,
    port: &mut TranslatedPort,
    now_ns: u64,
    idle_ns: u64,
) -> u64 {
    let Some(record) = FLOW_PORTS.get_ptr_mut(index.port) else {
        return 0;
    };
    if unsafe { (*record).issued_at_ns != index.issued_at_ns || (*record).client != *client } {
        return 0;
    }

    if !unsafe { refresh(record, now_ns, idle_ns) } {
        return 0;
    }

    port.source_port = index.port.source_port;
    index.issued_at_ns
}

/// Validate the backend's service address and both ownership records before returning the
/// original client. This keeps a delayed reply from being translated using a stale index.
#[inline(always)]
pub fn reply_owner(
    port: &TranslatedPort,
    vip: &[u8; 16],
    now_ns: u64,
    idle_ns: u64,
) -> Option<FlowOwner> {
    let record = FLOW_PORTS.get_ptr_mut(port)?;
    if unsafe { (*record).vip != *vip } {
        return None;
    }

    let client = unsafe { (*record).client };
    let index = unsafe { FLOW_CLIENTS.get(client).copied() }?;
    if index.port != *port || unsafe { index.issued_at_ns != (*record).issued_at_ns } {
        return None;
    }

    if !unsafe { refresh(record, now_ns, idle_ns) } {
        return None;
    }
    Some(FlowOwner {
        client,
        issued_at_ns: index.issued_at_ns,
    })
}

/// Start the reuse delay for this allocation after a close or withdrawal. The timestamp
/// check prevents an older packet or withdrawal request from retiring a newer owner.
#[inline(never)]
pub fn retire_flow(port: &TranslatedPort, issued_at_ns: u64, now_ns: u64) {
    let Some(record) = FLOW_PORTS.get_ptr_mut(port) else {
        return;
    };
    if unsafe { (*record).issued_at_ns } != issued_at_ns {
        return;
    }

    unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);
        if (*record).retired == 0 {
            (*record).retired = 1;
            (*record).deadline_ns = now_ns.saturating_add(PORT_REUSE_NS);
        }
        unlock(record_lock);
    }
}

/// Renew a live reservation. Holding the lock keeps revocation from racing with a refresh.
#[inline(never)]
unsafe fn refresh(record: *mut Translation, now_ns: u64, idle_ns: u64) -> bool {
    let record_lock = addr_of_mut!((*record).lock);
    lock(record_lock);

    let live = (*record).retired == 0 && now_ns < (*record).deadline_ns;
    if live {
        (*record).deadline_ns = (*record).deadline_ns.max(now_ns.saturating_add(idle_ns));
    }

    unlock(record_lock);
    live
}

/// Allow a single reclaimer to free an expired port after its delayed-reply window.
/// Remove the forward index only if it still names this allocation.
#[inline(always)]
pub fn reclaim_port(port: &TranslatedPort, now_ns: u64, reuse_delay_ns: u64) -> bool {
    let Some(record) = FLOW_PORTS.get_ptr_mut(port) else {
        return false;
    };

    let client = unsafe { (*record).client };
    let issued_at_ns = unsafe { (*record).issued_at_ns };
    let published = unsafe { FLOW_CLIENTS.get(client).copied() }
        .is_some_and(|index| index.port == *port && index.issued_at_ns == issued_at_ns);

    // Leave a claim alone while its forward insert is pending. The claiming packet either
    // installs that index or retires its own claim before returning.
    let reusable = unsafe {
        let record_lock = addr_of_mut!((*record).lock);
        lock(record_lock);

        if published && (*record).retired == 0 && now_ns >= (*record).deadline_ns {
            (*record).deadline_ns = (*record).deadline_ns.saturating_add(reuse_delay_ns);
            (*record).retired = 1;
        }
        let reusable = (*record).retired == 1 && now_ns >= (*record).deadline_ns;
        if reusable {
            // Claim deletion under the lock. Map deletion runs after unlocking, so another
            // reclaimer must see that this call already took responsibility for both entries.
            (*record).retired = 2;
        }

        unlock(record_lock);
        reusable
    };
    if !reusable {
        return false;
    }

    if published {
        let _ = FLOW_CLIENTS.remove(client);
    }
    FLOW_PORTS.remove(port).is_ok()
}
