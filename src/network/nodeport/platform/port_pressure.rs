use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use aya::maps::{HashMap as BpfHashMap, MapData, MapError};
use aya::{Ebpf, Pod};
use uuid::Uuid;

use super::super::flow_keys::{
    PAGE_COUNT, PORT_COUNT, PORT_PAGES_MAP, PORT_PRESSURE_MAP, PortDestination, PortPage,
    PortPageKey, REMOVING_PAGE,
};
use super::super::{SNAT_PRESSURE_INTERVAL, SourceEndpoint};
use super::ReplyHook;
use super::source_policies::source_address;

const BATCH_SIZE: usize = 16;
const BPF_F_LOCK: u64 = 4;
const SAMPLE_LIFETIME: Duration = Duration::from_secs(2);

unsafe impl Pod for PortDestination {}
unsafe impl Pod for PortPageKey {}
unsafe impl Pod for PortPage {}

/// Track how quickly a backend is using its remaining ports.
struct Sample {
    at: Instant,
    occupied: u64,
}

/// Read a bounded set of backend signals from ingress. Translated ports that
/// are waiting for safe reuse count toward the same limit as active connections.
pub(super) struct PortPressure {
    pending: BpfHashMap<MapData, PortDestination, u8>,
    pages: BpfHashMap<MapData, PortPageKey, PortPage>,
    samples: HashMap<PortDestination, Sample>,
    activation_time: Duration,
}

impl PortPressure {
    /// Share the maps used by ingress so the controller reads live reservations.
    pub(super) fn open(ingress: &mut Ebpf) -> Result<Self> {
        Ok(Self {
            pending: ingress
                .take_map(PORT_PRESSURE_MAP)
                .context("find NodePort port pressure map")?
                .try_into()?,
            pages: ingress
                .take_map(PORT_PAGES_MAP)
                .context("find NodePort port pages")?
                .try_into()?,
            samples: HashMap::new(),
            activation_time: SNAT_PRESSURE_INTERVAL,
        })
    }

    /// Check the full destination range after ingress finds a busy page. A
    /// concentrated set of client ports can fill a page well before the overlay
    /// needs another address.
    pub(super) fn growth_requests(
        &mut self,
        reply_hooks: &HashMap<Uuid, ReplyHook>,
        endpoints: &HashMap<Uuid, SourceEndpoint>,
    ) -> Result<HashMap<Uuid, usize>> {
        let pending = self
            .pending
            .keys()
            .take(BATCH_SIZE)
            .collect::<Result<Vec<_>, _>>()?;
        let now = Instant::now();
        self.samples
            .retain(|_, sample| now.duration_since(sample.at) <= SAMPLE_LIFETIME);

        let mut requests = HashMap::new();
        for destination in pending {
            // Clear the signal before reading its pages. Packets that arrive
            // during the measurement can then ask for another check.
            self.pending
                .remove(&destination)
                .context("acknowledge NodePort port pressure")?;
            let Some((network, _)) = reply_hooks
                .iter()
                .find(|(_, hook)| hook.ifindex == destination.overlay_ifindex)
            else {
                continue;
            };
            let Some(endpoint) = endpoints.get(network) else {
                continue;
            };

            let occupied = self.occupied_ports(destination, &endpoint.addresses)?;
            let capacity = endpoint.addresses.len() as u64 * u64::from(PORT_COUNT);
            let remaining = capacity.saturating_sub(occupied);
            let previous = self
                .samples
                .insert(destination, Sample { at: now, occupied });
            let depletion_rate = previous
                .filter(|sample| sample.at < now)
                .map_or(0.0, |sample| {
                    occupied.saturating_sub(sample.occupied) as f64
                        / now.duration_since(sample.at).as_secs_f64()
                });

            if needs_address(remaining, depletion_rate, self.activation_time) {
                requests.insert(*network, endpoint.addresses.len() + 1);
            }
        }

        Ok(requests)
    }

    /// Keep a conservative estimate of the time needed to install and publish
    /// an address. Slower installations need more room for incoming connections.
    pub(super) fn record_activation(&mut self, elapsed: Duration) {
        self.activation_time = self.activation_time.max(elapsed);
    }

    /// Count occupied ports across installed addresses for one backend. Read
    /// each page under the same lock that ingress uses to reserve its ports.
    fn occupied_ports(&self, destination: PortDestination, addresses: &[IpAddr]) -> Result<u64> {
        let mut occupied = 0;
        for &address in addresses {
            let source_ip = source_address(address);
            for page in 0..PAGE_COUNT {
                let key = PortPageKey {
                    destination,
                    source_ip,
                    page,
                };
                match self.pages.get(&key, BPF_F_LOCK) {
                    Ok(page) if page.occupied_count != REMOVING_PAGE => {
                        occupied += u64::from(page.occupied_count);
                    }
                    Ok(_) | Err(MapError::KeyNotFound) => {}
                    Err(error) => return Err(error).context("read NodePort port page occupancy"),
                }
            }
        }

        Ok(occupied)
    }
}

/// Keep a quarter of one address free for bursts. Grow sooner when recent
/// traffic would use that margin before another address could be published.
fn needs_address(remaining: u64, depletion_rate: f64, activation_time: Duration) -> bool {
    let ports = f64::from(PORT_COUNT);
    let time_to_publish = activation_time + SNAT_PRESSURE_INTERVAL;
    let traffic = depletion_rate * time_to_publish.as_secs_f64();
    let headroom = traffic.clamp(ports / 4.0, ports / 2.0);

    remaining as f64 <= headroom
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A growing destination needs enough free ports to cover the next poll and installation.
    #[test]
    fn growth_accounts_for_free_ports_and_installation_time() {
        let activation_time = Duration::from_millis(250);
        let margin = u64::from(PORT_COUNT / 4);

        assert!(needs_address(margin, 0.0, activation_time));
        assert!(!needs_address(margin + 1, 0.0, activation_time));
        assert!(needs_address(margin + 1, 50_000.0, activation_time));
        assert!(!needs_address(
            u64::from(PORT_COUNT),
            50_000.0,
            activation_time
        ));
    }
}
