//! Recover address reuse deadlines without restoring the previous publisher's connections.

use super::flow_keys::{
    FLOW_LIVE, FLOW_RECLAIMING, FLOW_RETIRED, FLOW_RETIRING, FlowRecord, TCP_IDLE_NS,
    TranslatedPort, UDP_IDLE_NS, reuse_delay,
};
use crate::network::snat::activation::PublisherAddresses;
use anyhow::{Context, Result, bail};
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use once_cell::sync::OnceCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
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

impl FlowDeadlines {
    /// Take one snapshot after the former publisher has stopped. A missing pin is
    /// unknown ownership. Only a complete walk of the original map can prove it empty.
    pub(crate) fn read(path: &Path) -> Result<Option<Self>> {
        if !path.try_exists()? {
            return Ok(None);
        }
        let map = MapData::from_pin(path).context("open the former NodePort ownership map")?;
        let ports = BpfHashMap::<_, TranslatedPort, FlowRecord>::try_from(Map::HashMap(map))?;
        let mut deadlines = Self::default();
        for key in ports.keys() {
            let key = key?;
            let record = ports.get(&key, super::platform::FLOW_RECORD_LOCK)?;
            deadlines.record(&key, record.state, record.deadline_ns)?;
        }

        Ok(Some(deadlines))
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
