//! Count a transferred wait from the receiver's first observation. Its clock
//! need not agree with the publisher's wall clock.

use super::Ownership;
use crate::network::claims::NetworkAddressRecord;
use anyhow::Result;
use std::time::{Duration, Instant};

impl Ownership {
    /// Recover the local deadline across restarts. A fresh kernel clock starts
    /// at boot, which is already later than an observation made before reboot.
    #[cfg(target_os = "linux")]
    pub(super) fn remaining_wait(
        &self,
        record: &NetworkAddressRecord,
        wait_ns: u64,
    ) -> Result<Duration> {
        use crate::network::nodeport::recovery::RecoveryClock;
        use redb::{ReadableTable, TableDefinition};
        type BootDeadline<'a> = (&'a [u8; 16], u64);
        const WAITS: TableDefinition<(&[u8; 16], &[u8]), BootDeadline<'_>> =
            TableDefinition::new("local-nodeport-return-deadlines");

        let clock = RecoveryClock::now()?;
        let key = record.key()?;
        let key = (self.store.local_actor().as_bytes(), key.as_ref());
        let write = self.database.begin_write()?;
        let deadline;
        {
            let mut table = write.open_table(WAITS)?;
            let previous = table.get(key)?.map(|row| {
                let (boot, deadline) = row.value();
                (*boot, deadline)
            });
            if let Some((boot, previous)) = previous
                && boot == *clock.boot.as_bytes()
            {
                return Ok(Duration::from_nanos(previous.saturating_sub(clock.now_ns)));
            }
            deadline = if previous.is_some() {
                wait_ns
            } else {
                clock.now_ns.saturating_add(wait_ns)
            };
            table.insert(key, (clock.boot.as_bytes(), deadline))?;
        }
        write.commit()?;
        Ok(Duration::from_nanos(deadline.saturating_sub(clock.now_ns)))
    }

    /// Hosts without the Linux dataplane can conservatively restart the wait.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn remaining_wait(
        &self,
        _record: &NetworkAddressRecord,
        wait_ns: u64,
    ) -> Result<Duration> {
        Ok(Duration::from_nanos(wait_ns))
    }

    /// Use a monotonic timer after recovering the persisted duration.
    pub(super) fn deadline(&self, record: &NetworkAddressRecord, wait_ns: u64) -> Result<Instant> {
        let start = Instant::now();
        Ok(start + self.remaining_wait(record, wait_ns)?)
    }
}
