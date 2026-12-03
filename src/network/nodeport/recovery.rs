//! Recover address reuse deadlines without restoring the previous publisher's connections.

use super::flow_keys::{
    FLOW_LIVE, FLOW_RECLAIMING, FLOW_RETIRED, FLOW_RETIRING, FlowRecord, TCP_IDLE_NS,
    TranslatedPort, UDP_IDLE_NS, reuse_delay,
};
use crate::network::snat::activation::PublisherAddresses;
use anyhow::{Context, Result, bail, ensure};
use aya::maps::{HashMap as BpfHashMap, IterableMap, Map, MapData};
use aya_obj::generated::{bpf_attr__bindgen_ty_3 as LookupBatch, bpf_cmd::BPF_MAP_LOOKUP_BATCH};
use once_cell::sync::OnceCell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(crate) struct RecoveryClock {
    pub boot: Uuid,
    pub now_ns: u64,
}

impl RecoveryClock {
    /// Match the packet hooks' monotonic clock and distinguish readings from different boots.
    pub(crate) fn now() -> Result<Self> {
        static BOOT: OnceCell<Uuid> = OnceCell::new();
        let boot = *BOOT.get_or_try_init(|| -> Result<_> {
            Ok(procfs::sys::kernel::random::boot_id()?.parse()?)
        })?;
        let now_ns = super::platform::monotonic_ns()?;
        Ok(Self { boot, now_ns })
    }
}

/// Cover the longer of the TCP and UDP idle lifetimes, including delayed replies after expiry.
pub(crate) fn maximum_drain_ns() -> u64 {
    (TCP_IDLE_NS + reuse_delay(6)).max(UDP_IDLE_NS + reuse_delay(17))
}

/// Keep one pin to the actual reverse map. Its unique name prevents a different or empty
/// map created during repair from being mistaken for proof that an address was unused.
pub(crate) struct OwnershipPin {
    id: Uuid,
    pinned: OnceCell<()>,
}

impl OwnershipPin {
    /// Assign a fresh name when the manager takes ownership of a new reverse map.
    pub(crate) fn new() -> Self {
        Self {
            id: Uuid::new_v4(),
            pinned: OnceCell::new(),
        }
    }

    /// Pin the map before recording any address that may need it on restart.
    pub(crate) fn ensure(&self, publisher: &PublisherAddresses, map: &MapData) -> Result<()> {
        self.pinned.get_or_try_init(|| {
            publisher.record_ownership_map(self.id)?;
            map.pin(pin_path(self.id))
                .context("pin the NodePort ownership map for restart")
        })?;
        Ok(())
    }
}

/// Use the complete UUID as a bpffs name so the pin is independent of the live map path.
pub(crate) fn pin_path(id: Uuid) -> PathBuf {
    PathBuf::from(super::MAP_DIRECTORY).join(id.simple().to_string())
}

#[derive(Default)]
pub(crate) struct FlowDeadlines(HashMap<(u32, IpAddr), u64>);

type OwnershipMap<'a> = BpfHashMap<&'a MapData, TranslatedPort, FlowRecord>;
const INITIAL_BATCH_SIZE: usize = 256;

impl FlowDeadlines {
    /// Only a complete read of the recorded map can prove an address is idle.
    pub(crate) fn read(path: &Path, include_interface: impl Fn(u32) -> bool) -> Option<Self> {
        let result = MapData::from_pin(path)
            .and_then(Map::from_map_data)
            .context("open the NodePort ownership map")
            .and_then(|map| Self::scan(&map, include_interface));
        match result {
            Ok(deadlines) => Some(deadlines),
            Err(error) => {
                tracing::warn!(target: "network", path = %path.display(), "waiting the full flow lifetime because the NodePort ownership map could not be read: {error:#}");
                None
            }
        }
    }

    /// Scan by hash bucket so deletions on other overlays cannot restart the walk.
    /// The kernel copies each record under the lock used by both packet hooks.
    pub(super) fn scan(map: &Map, include_interface: impl Fn(u32) -> bool) -> Result<Self> {
        ensure!(
            matches!(map, Map::HashMap(_)),
            "expected a NodePort ownership map that cannot evict flows"
        );
        let ports = OwnershipMap::try_from(map).context("check the NodePort flow record layout")?;

        // FlowRecord contains only integers. Both buffers are initialized before the
        // kernel writes into them, including when a batch only partially fills them.
        let empty_record = unsafe { std::mem::zeroed::<FlowRecord>() };
        let mut keys = vec![TranslatedPort::default(); INITIAL_BATCH_SIZE];
        let mut records = vec![empty_record; keys.len()];
        let mut cursor: Option<u32> = None;
        let mut deadlines = Self::default();
        loop {
            let batch = read_flow_batch(&ports, cursor, &mut keys, &mut records);
            let (count, next) = match batch {
                Ok(batch) => batch,
                Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
                    // Linux copies a whole bucket at once. Grow the buffers and retry
                    // the same bucket if all its records do not fit.
                    let capacity = keys
                        .len()
                        .saturating_mul(2)
                        .min(ports.map().info()?.max_entries() as usize);
                    ensure!(
                        capacity > keys.len(),
                        "ownership map bucket exceeds map capacity"
                    );
                    keys.resize(capacity, TranslatedPort::default());
                    records.resize(capacity, empty_record);
                    continue;
                }
                Err(error) => {
                    return Err(error).context("read a batch of NodePort flow records");
                }
            };

            for (key, record) in keys.iter().zip(&records).take(count) {
                if include_interface(key.overlay_ifindex) {
                    deadlines.record(key, record.state, record.deadline_ns)?;
                }
            }

            cursor = next;
            if cursor.is_none() {
                return Ok(deadlines);
            }
        }
    }

    /// Reduce the flow records to one deadline per address on each private link.
    fn record(&mut self, key: &TranslatedPort, state: u32, deadline_ns: u64) -> Result<()> {
        let address = match key.family {
            4 => IpAddr::V4(Ipv4Addr::new(
                key.source_ip[0],
                key.source_ip[1],
                key.source_ip[2],
                key.source_ip[3],
            )),
            6 => IpAddr::from(key.source_ip),
            family => bail!("unexpected NodePort address family {family} in the ownership map"),
        };

        // A retired tuple already has a reuse deadline. For a live connection allow
        // its remaining idle lifetime and a full interval for delayed replies.
        let deadline = match state {
            FLOW_RETIRED | FLOW_RETIRING | FLOW_RECLAIMING => deadline_ns,
            FLOW_LIVE => deadline_ns.saturating_add(reuse_delay(key.protocol)),
            state => bail!("unexpected NodePort flow state {state} in the ownership map"),
        };
        let last = self.0.entry((key.overlay_ifindex, address)).or_default();
        *last = (*last).max(deadline);
        Ok(())
    }

    /// A complete map walk proves that an address with no recorded tuple can be reused.
    pub(crate) fn last_deadline(&self, interface: u32, address: IpAddr) -> u64 {
        self.0
            .get(&(interface, address))
            .copied()
            .unwrap_or_default()
    }

    /// Release the former map only after its address holds have committed to local storage.
    pub(crate) fn remove_pin(path: &Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("release the former NodePort ownership map"),
        }
    }
}

/// Read locked records from the validated ownership map. A missing cursor in the
/// result marks the last batch, which can still contain keys and values.
fn read_flow_batch(
    map: &OwnershipMap<'_>,
    cursor: Option<u32>,
    keys: &mut [TranslatedPort],
    records: &mut [FlowRecord],
) -> io::Result<(usize, Option<u32>)> {
    let mut next = 0u32;
    let mut batch = LookupBatch {
        map_fd: map.map().fd().as_fd().as_raw_fd() as u32,
        in_batch: cursor
            .as_ref()
            .map_or(0, |value| std::ptr::from_ref(value) as u64),
        out_batch: (&raw mut next) as u64,
        keys: keys.as_mut_ptr() as u64,
        values: records.as_mut_ptr() as u64,
        count: keys.len().min(records.len()) as u32,
        elem_flags: super::platform::FLOW_RECORD_LOCK,
        flags: 0,
    };

    // Aya does not expose batch lookup. Both buffers match the kernel map's layout
    // and stay allocated until the syscall returns.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_LOOKUP_BATCH as libc::c_uint,
            &raw mut batch,
            size_of::<LookupBatch>(),
        )
    };
    if result == 0 {
        return Ok((batch.count as usize, Some(next)));
    }

    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok((batch.count as usize, None));
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::super::source_keys::ipv4_source_bytes;
    use super::*;
    use std::net::Ipv6Addr;

    /// A snapshot must retain the longest wait for each address and interface independently.
    #[test]
    fn recovery_uses_the_last_flow_deadline_for_each_address() -> Result<()> {
        let v4 = Ipv4Addr::new(10, 44, 0, 64);
        let v6 = Ipv6Addr::LOCALHOST;
        let tcp = TranslatedPort {
            family: 4,
            protocol: 6,
            source_ip: ipv4_source_bytes(v4.octets()),
            overlay_ifindex: 17,
            ..Default::default()
        };
        let udp = TranslatedPort {
            family: 6,
            protocol: 17,
            source_ip: v6.octets(),
            ..tcp
        };
        let other_link = TranslatedPort {
            overlay_ifindex: 18,
            ..tcp
        };

        let mut deadlines = FlowDeadlines::default();
        deadlines.record(&tcp, FLOW_LIVE, 100)?;
        deadlines.record(&tcp, FLOW_RETIRED, 200)?;
        deadlines.record(&udp, FLOW_LIVE, 300)?;
        deadlines.record(&other_link, FLOW_RETIRED, 400)?;

        assert_eq!(deadlines.last_deadline(17, v4.into()), 100 + reuse_delay(6));
        assert_eq!(
            deadlines.last_deadline(17, v6.into()),
            300 + reuse_delay(17)
        );
        assert_eq!(deadlines.last_deadline(18, v4.into()), 400);
        assert_eq!(deadlines.last_deadline(18, v6.into()), 0);
        Ok(())
    }
}
