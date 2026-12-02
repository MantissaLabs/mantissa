use super::{next_map_key, source_policies::source_address};
use crate::network::lb::BackendTable;
use crate::network::lb::backend_table_layout::{FIRST_BACKEND_SLOT, HEADER_SLOT};
use crate::network::nodeport::flow_keys::{
    FLOW_LIVE, FLOW_RETIRED, FlowRecord, ReclaimRequest, TranslatedPort,
};
use crate::network::snat::activation::PublisherAddresses;
use anyhow::{Context, Result};
use aya::maps::{HashMap as BpfHashMap, IterableMap, MapData, MapError};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, Pod};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) const FLOW_CLIENTS_MAP: &str = "FLOW_CLIENTS";
pub(super) const FLOW_PORTS_MAP: &str = "FLOW_PORTS";
pub(super) const RECLAIM_PROGRAM: &str = "nodeport_flow_reclaim";
const BATCH_SIZE: usize = 1024;
const BATCH_TIME: Duration = Duration::from_millis(1);
pub(super) const IDLE_PAUSE: Duration = Duration::from_millis(250);
const SCAN_PAUSE: Duration = Duration::from_millis(10);
const BUSY_PAUSE: Duration = Duration::from_millis(2);
pub(in crate::network::nodeport) const FLOW_RECORD_LOCK: u64 = 4;

unsafe impl Pod for FlowRecord {}
unsafe impl Pod for TranslatedPort {}

/// Keep the endpoints in the published backend array by their wire address
/// and MAC. The fingerprint lets unchanged discovery updates reuse the set.
struct PublishedBackends {
    fingerprint: [u8; 16],
    endpoints: HashSet<([u8; 16], [u8; 6])>,
}

/// Walk flow ownership in short passes. The worker keeps these handles when the
/// packet hooks detach so retired ports can become available while idle.
pub(super) struct FlowReclaimer {
    pin: super::super::recovery::OwnershipPin,
    program: SchedClassifier,
    ports: BpfHashMap<MapData, TranslatedPort, FlowRecord>,
    publications: HashMap<u64, PublishedBackends>,
    cursor: Option<TranslatedPort>,
}

impl FlowReclaimer {
    /// Open a separate handle to the reclaimer so dropping the ingress object
    /// releases the packet hooks without stopping flow cleanup.
    pub(super) fn open(ingress: &mut Ebpf, root: &Path) -> Result<Self> {
        let map = ingress
            .take_map(FLOW_PORTS_MAP)
            .context("find NodePort port ownership")?;
        let program: &mut SchedClassifier = ingress
            .program_mut(RECLAIM_PROGRAM)
            .context("find the NodePort reclaimer")?
            .try_into()?;
        program.load().context("load the NodePort port reclaimer")?;

        let path = root.join(RECLAIM_PROGRAM);
        program
            .pin(&path)
            .context("pin the NodePort port reclaimer")?;
        let opened = SchedClassifier::from_pin(&path);
        program
            .unpin()
            .context("unpin the NodePort port reclaimer")?;

        Ok(Self {
            pin: super::super::recovery::OwnershipPin::new(),
            program: opened.context("open the NodePort port reclaimer")?,
            ports: map.try_into().context("open NodePort port ownership")?,
            publications: HashMap::new(),
            cursor: None,
        })
    }

    /// Identify the reverse map whose live and retired tuples protect published addresses.
    pub(super) fn pin_ownership(&self, publisher: &PublisherAddresses) -> Result<()> {
        self.pin.ensure(publisher, self.ports.map())
    }

    /// Both packet hooks must use the map we will inspect after a restart. A replaced
    /// pin could otherwise make a busy address appear unused.
    pub(super) fn verify_ownership_map(&self, program: &Ebpf) -> Result<()> {
        let Some(aya::maps::Map::HashMap(map)) = program.map(FLOW_PORTS_MAP) else {
            anyhow::bail!("missing NodePort port ownership map");
        };
        anyhow::ensure!(
            map.info()?.id() == self.ports.map().info()?.id(),
            "NodePort packet hooks and reclaimer have different port ownership maps"
        );
        Ok(())
    }

    /// Save the backends the kernel can select for this publication. A normal
    /// refresh keeps existing flows whose endpoint is still in the new table.
    pub(super) fn publish(
        &mut self,
        publication: u64,
        table: &BackendTable,
        ipv4: bool,
    ) -> Result<()> {
        let header = unsafe { table.get(&HEADER_SLOT, 0)?.header };
        if self
            .publications
            .get(&publication)
            .is_some_and(|previous| previous.fingerprint == header.fingerprint)
        {
            return Ok(());
        }

        let mut endpoints = HashSet::with_capacity(header.count as usize);
        for index in FIRST_BACKEND_SLOT..=header.count {
            let backend = unsafe { table.get(&index, 0)?.backend };
            let address = if ipv4 {
                let [.., a, b, c, d] = backend.address;
                source_address(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
            } else {
                backend.address
            };
            endpoints.insert((address, backend.mac));
        }

        self.publications.insert(
            publication,
            PublishedBackends {
                fingerprint: header.fingerprint,
                endpoints,
            },
        );
        Ok(())
    }

    /// Mark the publication gone after its selectors have been deleted. The
    /// worker will retire its flows on the next pass through their map entries.
    pub(super) fn withdraw(&mut self, publication: u64) {
        self.publications.remove(&publication);
    }

    /// Check only a bounded number of entries before yielding to the controller.
    /// Shorten the pause when entries need cleanup so expired ports return faster.
    pub(super) fn reap(&mut self) -> Result<Duration> {
        let now = monotonic_ns()?;
        let started = Instant::now();
        let fd = self.ports.map().fd().as_fd().as_raw_fd();
        let mut worked = false;

        for _ in 0..BATCH_SIZE {
            if started.elapsed() >= BATCH_TIME {
                break;
            }

            let Some(next) = next_map_key(fd, self.cursor.as_ref())? else {
                self.cursor = None;
                return Ok(if worked { BUSY_PAUSE } else { IDLE_PAUSE });
            };
            let Some(record) = self.record(&next)? else {
                continue;
            };

            let withdrawn = record.state == FLOW_LIVE
                && !self
                    .publications
                    .get(&record.client.publication_id)
                    .is_some_and(|backends| {
                        backends
                            .endpoints
                            .contains(&(next.backend_ip, record.backend_mac))
                    });
            let expired =
                matches!(record.state, FLOW_LIVE | FLOW_RETIRED) && record.deadline_ns <= now;

            if withdrawn || expired {
                worked = true;
                let allocation = if withdrawn { record.issued_at_ns } else { 0 };
                if run_reclaimer(&self.program, next, allocation)? {
                    // Linux restarts the walk if the cursor is gone. Keep the
                    // previous key when the reclaimer deletes this one.
                    continue;
                }
            }

            self.cursor = Some(next);
        }

        Ok(if worked { BUSY_PAUSE } else { SCAN_PAUSE })
    }

    /// Read a consistent ownership record while packet hooks may be renewing its deadline.
    fn record(&self, port: &TranslatedPort) -> Result<Option<FlowRecord>> {
        match self.ports.get(port, FLOW_RECORD_LOCK) {
            Ok(record) => Ok(Some(record)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error).context("read NodePort port ownership"),
        }
    }
}

/// Submit a port to the reclaimer using a synthetic test-run packet. The kernel checks
/// the deadline again because packets can change it after the manager's map read.
fn run_reclaimer(program: &SchedClassifier, port: TranslatedPort, allocation: u64) -> Result<bool> {
    const ETH_HEADER_LEN: usize = 14;
    let request = ReclaimRequest {
        allocation,
        port,
        padding: [0; 4],
    };
    let mut frame = [0u8; ETH_HEADER_LEN + size_of::<ReclaimRequest>()];

    // The request has only integers and explicitly initialized padding.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&raw const request).cast::<u8>(),
            size_of::<ReclaimRequest>(),
        )
    };
    frame[ETH_HEADER_LEN..].copy_from_slice(bytes);
    let result = program
        .test_run(TestRunOptions {
            data_in: Some(&frame),
            ..Default::default()
        })
        .context("run the NodePort reclaim program")?;
    Ok(result.return_value != 0)
}

/// Use the classifiers' monotonic time base so manager and kernel agree on expiry.
pub(in crate::network) fn monotonic_ns() -> Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return Err(std::io::Error::last_os_error()).context("read the NodePort reclaim clock");
    }
    Ok((now.tv_sec as u64) * 1_000_000_000 + now.tv_nsec as u64)
}
