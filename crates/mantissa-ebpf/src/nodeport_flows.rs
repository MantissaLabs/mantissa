use core::ptr::addr_of_mut;

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use crate::nodeport_flow_keys::{ClientFlow, FlowIndex, TranslatedPort};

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

/// Look up the client's current assignment or claim one port already held by the publisher.
/// The caller can probe a different port when this candidate is busy.
#[inline(always)]
pub fn claim_port(
    client: &ClientFlow,
    candidate: &TranslatedPort,
    vip: &[u8; 16],
    now_ns: u64,
    idle_ns: u64,
) -> Option<TranslatedPort> {
    if let Some(index) = unsafe { FLOW_CLIENTS.get(client).copied() } {
        return verify_request(client, &index, now_ns, idle_ns);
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
        .insert(candidate, &translation, BPF_NOEXIST as u64)
        .is_err()
    {
        let winner = unsafe { FLOW_CLIENTS.get(client).copied() }?;
        return verify_request(client, &winner, now_ns, idle_ns);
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
        return verify_request(client, &index, now_ns, idle_ns);
    }

    // This invocation owns the unpublished candidate. It can be reclaimed immediately because
    // a failed forward insert leaves no packet that can reference the candidate.
    if let Some(record) = FLOW_PORTS.get_ptr_mut(candidate) {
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

    let winner = unsafe { FLOW_CLIENTS.get(client).copied() }?;
    verify_request(client, &winner, now_ns, idle_ns)
}

/// Verify that the forward index still refers to the client who owns this translation.
#[inline(always)]
fn verify_request(
    client: &ClientFlow,
    index: &FlowIndex,
    now_ns: u64,
    idle_ns: u64,
) -> Option<TranslatedPort> {
    let record = FLOW_PORTS.get_ptr_mut(index.port)?;
    if unsafe { (*record).issued_at_ns != index.issued_at_ns || (*record).client != *client } {
        return None;
    }

    if !unsafe { refresh(record, now_ns, idle_ns) } {
        return None;
    }
    Some(index.port)
}

/// Restore a reply only if its VIP and both map entries agree on the allocation.
#[inline(always)]
pub fn reply_client(
    port: &TranslatedPort,
    vip: &[u8; 16],
    now_ns: u64,
    idle_ns: u64,
) -> Option<ClientFlow> {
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
    Some(client)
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
        let reusable = (*record).retired != 0 && now_ns >= (*record).deadline_ns;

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
