use super::next_map_key;
use crate::network::nodeport::flow_keys::{ClientFlow, ReclaimRequest, TranslatedPort};
use anyhow::{Context, Result};
use aya::maps::{HashMap as BpfHashMap, IterableMap, MapData, MapError};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, Pod};
use std::collections::HashSet;
use std::os::fd::{AsFd, AsRawFd};

pub(super) const FLOW_CLIENTS_MAP: &str = "FLOW_CLIENTS";
pub(super) const FLOW_PORTS_MAP: &str = "FLOW_PORTS";
const PROGRAM: &str = "nodeport_flow_reclaim";
const BATCH_SIZE: usize = 256;
const BPF_F_LOCK: u64 = 4;

/// Matches the layout of the BPF ownership record. The manager reads the deadline for idle
/// cleanup and the client's publication ID when withdrawing a service.
#[repr(C)]
#[derive(Clone, Copy)]
struct PortRecord {
    lock: u32,
    state: u32,
    allocation: u64,
    deadline_ns: u64,
    client: ClientFlow,
    backend_mac: [u8; 6],
    public_port: u16,
    transport_state: u8,
    transport_flags: u8,
    padding: [u8; 6],
}

unsafe impl Pod for PortRecord {}
unsafe impl Pod for TranslatedPort {}

/// Schedules cleanup of translated ports. The manager finds candidates and the BPF reclaimer
/// checks their current state under the same lock used by the packet hooks.
pub(super) struct FlowReclaimer {
    ports: BpfHashMap<MapData, TranslatedPort, PortRecord>,
    cursor: Option<TranslatedPort>,
}

impl FlowReclaimer {
    /// Load the ownership map and reclaimer for this attachment. The manager invokes the
    /// reclaimer directly through BPF test-run whenever a port may be eligible for reuse.
    pub(super) fn open(ingress: &mut Ebpf) -> Result<Self> {
        let map = ingress
            .take_map(FLOW_PORTS_MAP)
            .context("find NodePort port ownership")?;
        let program: &mut SchedClassifier = ingress
            .program_mut(PROGRAM)
            .context("find the NodePort reclaimer")?
            .try_into()?;
        program.load().context("load the NodePort port reclaimer")?;
        Ok(Self {
            ports: map.try_into().context("open NodePort port ownership")?,
            cursor: None,
        })
    }

    /// Check a bounded number of ports during each refresh to keep discovery responsive.
    /// Save the cursor so later refreshes can reach entries beyond the first batch.
    pub(super) fn reap(&mut self, ingress: &Ebpf) -> Result<()> {
        let now = monotonic_ns()?;
        let fd = self.ports.map().fd().as_fd().as_raw_fd();
        for _ in 0..BATCH_SIZE {
            let Some(next) = next_map_key(fd, self.cursor.as_ref())? else {
                self.cursor = None;
                break;
            };

            let Some(record) = self.record(&next)? else {
                continue;
            };
            if record.deadline_ns <= now && run_reclaimer(ingress, next, 0)? {
                // The kernel restarts a map walk if its cursor is gone. Keep the last live
                // key so deleting this entry does not restart the scan.
                continue;
            }
            self.cursor = Some(next);
        }
        Ok(())
    }

    /// Retire the allocations for withdrawn publications. Clients can open new
    /// flows while these translated ports wait out their reuse delay.
    pub(super) fn withdraw(&mut self, ingress: &Ebpf, publications: &HashSet<u64>) -> Result<()> {
        if publications.is_empty() {
            return Ok(());
        }

        for port in self.ports.keys() {
            let port = port.context("walk NodePort port ownership during withdrawal")?;
            let Some(record) = self.record(&port)? else {
                continue;
            };
            if publications.contains(&record.client.publication_id) && record.state == 0 {
                run_reclaimer(ingress, port, record.allocation)?;
            }
        }
        Ok(())
    }

    /// Read a consistent ownership record while packet hooks may be renewing its deadline.
    fn record(&self, port: &TranslatedPort) -> Result<Option<PortRecord>> {
        match self.ports.get(port, BPF_F_LOCK) {
            Ok(record) => Ok(Some(record)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error).context("read NodePort port ownership"),
        }
    }
}

/// Submit a port to the reclaimer using a synthetic test-run packet. The kernel checks
/// the deadline again because packets can change it after the manager's map read.
fn run_reclaimer(ingress: &Ebpf, port: TranslatedPort, allocation: u64) -> Result<bool> {
    const ETH_HEADER_LEN: usize = 14;
    let program: &SchedClassifier = ingress
        .program(PROGRAM)
        .context("find the NodePort reclaimer")?
        .try_into()?;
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
pub(super) fn monotonic_ns() -> Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return Err(std::io::Error::last_os_error()).context("read the NodePort reclaim clock");
    }
    Ok((now.tv_sec as u64) * 1_000_000_000 + now.tv_nsec as u64)
}
