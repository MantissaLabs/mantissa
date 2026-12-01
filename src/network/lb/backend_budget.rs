use std::collections::HashMap;
use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use aya::Pod;
use aya::maps::{HashOfMaps, IterableMap, Map, MapData, MapError, MapInfo};

use super::platform::BackendTable;

// A slot holds 24 bytes. Measured array allocations also included a header
// and rounded up the allocation, so reserve 32 bytes per slot plus a page.
const SLOT_BYTES: u64 = 32;

#[derive(Debug, thiserror::Error)]
#[error(
    "backend table needs {needed} bytes with {reserved} bytes reserved out of a {limit} byte budget"
)]
pub(in crate::network) struct BackendBudgetExceeded {
    needed: u64,
    reserved: u64,
    limit: u64,
    pub(super) withdrew_previous: bool,
}

/// Track arrays by their kernel ID. The bridge and NodePort can reference the
/// same table or different generations while a service is being refreshed.
pub(super) struct BackendBudget {
    limit_bytes: u64,
    reserved_bytes: u64,
    page_bytes: u64,
    tables: HashMap<u32, u64>,
    pub(super) adopted_pins: bool,
}

impl BackendBudget {
    /// Start with the portion of the overlay budget reserved for backend arrays.
    pub(super) fn new(limit_bytes: u64) -> Self {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_bytes = u64::try_from(page_size)
            .ok()
            .filter(|size| *size > 0)
            .unwrap_or(65536);

        Self {
            limit_bytes,
            reserved_bytes: 0,
            page_bytes,
            tables: HashMap::new(),
            adopted_pins: false,
        }
    }

    /// Count arrays that survived a restart. Count a shared array only once.
    pub(super) fn adopt<K: Pod>(&mut self, path: &Path) -> Result<()> {
        if !path.try_exists()? {
            return Ok(());
        }

        let map = MapData::from_pin(path)?;
        let index = HashOfMaps::<_, K, BackendTable>::try_from(Map::HashOfMaps(map))?;
        for key in index.keys() {
            let table = index.get(&key?, 0)?;
            self.record(&table)?;
        }

        Ok(())
    }

    /// Check room for a complete replacement while the previous array is
    /// still reachable. A failed check leaves the previous generation visible.
    pub(super) fn check(&mut self, slots: u32) -> Result<()> {
        let needed = self.table_bytes(slots);
        if self.reserved_bytes.saturating_add(needed) > self.limit_bytes {
            // A public selector can still use an older array. Reclaim its
            // budget only when the kernel confirms the last reference is gone.
            self.tables.retain(|id, bytes| {
                let released = matches!(
                    MapInfo::from_id(*id),
                    Err(MapError::SyscallError(error))
                        if error.io_error.kind() == io::ErrorKind::NotFound
                );
                if released {
                    self.reserved_bytes -= *bytes;
                }
                !released
            });
        }

        if self.reserved_bytes.saturating_add(needed) > self.limit_bytes {
            return Err(BackendBudgetExceeded {
                needed,
                reserved: self.reserved_bytes,
                limit: self.limit_bytes,
                withdrew_previous: false,
            }
            .into());
        }

        Ok(())
    }

    /// Charge the new array before publishing a kernel reference to it.
    pub(super) fn record(&mut self, table: &BackendTable) -> Result<()> {
        let info = table
            .map()
            .info()
            .context("read the backend array's kernel ID")?;
        let bytes = self.table_bytes(info.max_entries());
        if self.tables.insert(info.id(), bytes).is_none() {
            self.reserved_bytes += bytes;
        }

        Ok(())
    }

    /// Include enough space for the array header and final page.
    fn table_bytes(&self, slots: u32) -> u64 {
        u64::from(slots) * SLOT_BYTES + self.page_bytes
    }
}
