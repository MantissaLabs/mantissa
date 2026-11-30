use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, VerifyingKey};
use mantissa_client::networks::{SnatReservationChange, SnatReservationWitness};
use mantissa_store::database::Database;
use parking_lot::{Mutex, RwLock};
use redb::{ReadableTable, TableDefinition};
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock};
use uuid::Uuid;

use crate::network::defaults::CidrBlock;
use crate::network::types::{NetworkDriver, NetworkSpecValue, NetworkStatus};

use super::validate_reservation;

const EXCLUSIONS: TableDefinition<&[u8], &str> = TableDefinition::new("snat-allocation-exclusions");

/// Local exclusions survive restart and remain in effect even if a stale network spec arrives.
pub(crate) struct AddressExclusions {
    database: Arc<Database>,
    cidrs: RwLock<HashMap<Uuid, Vec<String>>>,
    writers: RwLock<HashMap<Uuid, Arc<AddressWriters>>>,
}

/// Serialize address selection with a migration while tracking launches after selection.
#[derive(Default)]
pub(crate) struct AddressWriters {
    // Two task launches must not choose an address before either saves it.
    pub(crate) task_assignments: AsyncMutex<()>,
    pub(crate) allocations: AsyncRwLock<()>,
    applying: Mutex<HashMap<IpAddr, usize>>,
}

impl AddressWriters {
    /// Register the addresses a runtime is applying before it releases the allocation lock.
    /// Backend setup can then take the controller's realization lock in its normal order.
    pub(crate) fn track_application(
        self: &Arc<Self>,
        address: IpAddr,
        resolver: IpAddr,
    ) -> AddressApplication {
        let addresses = [address, resolver];
        let mut applying = self.applying.lock();
        for address in addresses {
            *applying.entry(address).or_default() += 1;
        }

        AddressApplication {
            writers: self.clone(),
            addresses,
        }
    }

    /// Reject a range that could still be installed by a runtime launch in progress.
    pub(crate) fn check_applications(&self, blocks: &[CidrBlock]) -> Result<()> {
        let applying = self.applying.lock();
        if let Some(address) = applying
            .keys()
            .find(|address| blocks.iter().any(|block| block.contains_address(**address)))
        {
            bail!("task network setup is still applying address {address}");
        }

        Ok(())
    }
}

/// Keep in-flight addresses visible until runtime setup returns or is cancelled.
pub(crate) struct AddressApplication {
    writers: Arc<AddressWriters>,
    addresses: [IpAddr; 2],
}

impl Drop for AddressApplication {
    /// Release only this launch's references so concurrent starts still protect shared addresses.
    fn drop(&mut self) {
        let mut applying = self.writers.applying.lock();
        for address in self.addresses {
            if let std::collections::hash_map::Entry::Occupied(mut count) = applying.entry(address)
            {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove();
                }
            }
        }
    }
}

impl AddressExclusions {
    /// Restore exclusions before the daemon can allocate addresses or reconcile BPF maps.
    pub(crate) fn load(database: Arc<Database>) -> Result<Self> {
        let mut cidrs = HashMap::new();
        let read = database.begin_read()?;
        match read.open_table(EXCLUSIONS) {
            Ok(table) => {
                for row in table.iter()? {
                    let (key, value) = row?;
                    cidrs.insert(
                        Uuid::from_slice(key.value())?,
                        ron::from_str(value.value())?,
                    );
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(error) => return Err(error.into()),
        }
        drop(read);

        Ok(Self {
            database,
            cidrs: RwLock::new(cidrs),
            writers: RwLock::new(HashMap::new()),
        })
    }

    /// Let ordinary address writers run together and wait for them during a migration check.
    pub(crate) fn writers(&self, network_id: Uuid) -> Arc<AddressWriters> {
        if let Some(lock) = self.writers.read().get(&network_id) {
            return lock.clone();
        }

        self.writers.write().entry(network_id).or_default().clone()
    }

    /// Read the effective allocation rules while the replicated reservation is catching up.
    pub(crate) fn effective_spec<'a>(
        &self,
        spec: &'a NetworkSpecValue,
    ) -> Cow<'a, NetworkSpecValue> {
        let stored = self.cidrs.read();
        let Some(excluded) = stored.get(&spec.id) else {
            return Cow::Borrowed(spec);
        };

        if contains_all(&spec.snat_source_cidrs, excluded) {
            return Cow::Borrowed(spec);
        }

        let mut effective = spec.clone();
        effective.snat_source_cidrs.extend(excluded.iter().cloned());
        effective.snat_source_cidrs.sort_unstable();
        effective.snat_source_cidrs.dedup();
        Cow::Owned(effective)
    }

    /// Refuse a proposal that would release an exclusion promised by an earlier witness.
    pub(crate) fn check(&self, change: &SnatReservationChange) -> Result<()> {
        if let Some(stored) = self.cidrs.read().get(&change.network_id)
            && !contains_all(&change.cidrs, stored)
        {
            bail!(
                "proposal omits an exclusion already saved on this node: {}",
                stored.join(", ")
            );
        }

        Ok(())
    }

    /// Persist the exclusion before allowing the writer to return a signed witness.
    /// The caller holds the exclusive writer lock until both the store and cache are updated.
    pub(crate) fn install(&self, change: &SnatReservationChange) -> Result<()> {
        let mut stored = self.cidrs.write();
        if stored.get(&change.network_id) == Some(&change.cidrs) {
            return Ok(());
        }

        let encoded = ron::to_string(&change.cidrs)?;
        let write = self.database.begin_write()?;
        write
            .open_table(EXCLUSIONS)?
            .insert(change.network_id.as_bytes().as_slice(), encoded.as_str())?;
        write
            .commit()
            .context("save local SNAT allocation exclusion")?;

        stored.insert(change.network_id, change.cidrs.clone());
        Ok(())
    }
}

/// Keep the migration append-only and bind it to the overlay that writers actually checked.
pub(crate) fn check_spec(change: &SnatReservationChange, spec: &NetworkSpecValue) -> Result<()> {
    if spec.driver != NetworkDriver::Vxlan
        || matches!(
            spec.status,
            NetworkStatus::Deleting | NetworkStatus::Deleted
        )
    {
        bail!("network {} is not a live VXLAN overlay", spec.id);
    }
    if spec.subnet_cidr != change.subnet_cidr {
        bail!(
            "network {} changed subnet during reservation migration",
            spec.id
        );
    }
    if spec.is_sealed() && spec.snat_source_cidrs != change.cidrs {
        bail!("network {} is sealed", spec.id);
    }
    if spec.snat_source_cidrs != change.previous_cidrs && spec.snat_source_cidrs != change.cidrs {
        bail!("network {} changed reservation during migration", spec.id);
    }

    let normalized = validate_reservation(&spec.subnet_cidr, spec.driver, &change.cidrs)?;
    if normalized != change.cidrs || !contains_all(&normalized, &change.previous_cidrs) {
        bail!("proposed reservation must add canonical prefixes and keep all existing prefixes");
    }

    Ok(())
}

/// Parse exclusion prefixes once before checking task, resolver, and VIP addresses.
pub(crate) fn blocks(cidrs: &[String]) -> Result<Vec<CidrBlock>> {
    cidrs
        .iter()
        .map(|cidr| CidrBlock::parse(cidr).map_err(anyhow::Error::msg))
        .collect()
}

/// Compare canonical reservation lists without treating a different prefix as the same grant.
fn contains_all(reservation: &[String], required: &[String]) -> bool {
    required
        .iter()
        .all(|cidr| reservation.binary_search(cidr).is_ok())
}

/// Hash every enrolled writer's UUID, independent of the order supplied by provisioning.
pub fn writer_digest(mut writers: Vec<Uuid>) -> [u8; 32] {
    writers.sort_unstable();
    let mut hash = blake3::Hasher::new();
    for writer in writers {
        hash.update(writer.as_bytes());
    }
    *hash.finalize().as_bytes()
}

/// Bind a witness to the exact network, reservation, and roster checked by the writer.
pub(crate) fn witness_payload(change: &SnatReservationChange, writer: Uuid) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("mantissa SNAT reservation witness v1");
    hash.update(writer.as_bytes());
    hash.update(change.network_id.as_bytes());
    hash.update(&change.writer_digest);
    hash.update(&(change.subnet_cidr.len() as u64).to_le_bytes());
    hash.update(change.subnet_cidr.as_bytes());

    for cidrs in [&change.previous_cidrs, &change.cidrs] {
        hash.update(&(cidrs.len() as u64).to_le_bytes());
        for cidr in cidrs {
            hash.update(&(cidr.len() as u64).to_le_bytes());
            hash.update(cidr.as_bytes());
        }
    }

    *hash.finalize().as_bytes()
}

/// Require a distinct signature from each enrolled writer before releasing any addresses.
pub(crate) fn verify_witnesses(
    change: &SnatReservationChange,
    writers: Vec<Uuid>,
    witnesses: &[SnatReservationWitness],
    key_for: impl Fn(Uuid) -> Option<VerifyingKey>,
) -> Result<()> {
    let mut missing: HashSet<_> = writers.into_iter().collect();
    for witness in witnesses {
        if !missing.remove(&witness.node_id) {
            bail!(
                "unexpected or duplicate reservation witness from {}",
                witness.node_id
            );
        }

        let key = key_for(witness.node_id)
            .with_context(|| format!("unknown signing key for {}", witness.node_id))?;
        let signature = Signature::try_from(witness.signature.as_slice())?;
        key.verify_strict(&witness_payload(change, witness.node_id), &signature)
            .with_context(|| format!("invalid reservation witness from {}", witness.node_id))?;
    }

    if let Some(writer) = missing.iter().min() {
        bail!("missing reservation witness from {writer}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::types::NetworkSpecDraft;

    /// Two launches can use the same resolver. Finishing one must keep the
    /// other visible to migration until it finishes applying its addresses.
    #[test]
    fn migration_checks_addresses_after_runtime_releases_the_allocation_lock() -> Result<()> {
        let writers = Arc::new(AddressWriters::default());
        let resolver = "10.42.0.225".parse()?;
        let prefixes = blocks(&["10.42.0.224/28".to_owned()])?;

        let (first, second) = {
            let _allocation = writers.allocations.try_read()?;
            let first = writers.track_application("10.42.0.14".parse()?, resolver);
            let second = writers.track_application("10.42.0.18".parse()?, resolver);
            (first, second)
        };

        let _migration = writers.allocations.try_write()?;
        drop(first);
        let conflict = writers
            .check_applications(&prefixes)
            .expect_err("the second launch still needs the resolver");
        assert!(conflict.to_string().contains("10.42.0.225"));

        drop(second);
        writers.check_applications(&prefixes)?;
        Ok(())
    }

    /// Restart before the committed spec arrives and keep excluding the prepared prefix.
    #[test]
    fn pending_exclusion_survives_restart() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("exclusions.redb");
        let spec = NetworkSpecValue::new(NetworkSpecDraft {
            name: "existing-overlay".to_owned(),
            description: String::new(),
            driver: NetworkDriver::Vxlan,
            subnet_cidr: "10.42.0.0/24".to_owned(),
            vni: 0,
            mtu: 1450,
            sealed: false,
            bpf_programs: Vec::new(),
        });
        let change = SnatReservationChange {
            network_id: spec.id,
            subnet_cidr: spec.subnet_cidr.clone(),
            previous_cidrs: Vec::new(),
            cidrs: vec!["10.42.0.224/28".to_owned()],
            writer_digest: writer_digest(vec![Uuid::new_v4()]),
        };

        {
            let exclusions = AddressExclusions::load(Arc::new(Database::create(&path)?))?;
            let writers = exclusions.writers(spec.id);
            let _guard = writers.allocations.try_write()?;
            exclusions.install(&change)?;
        }

        let exclusions = AddressExclusions::load(Arc::new(Database::open(path)?))?;
        let effective = exclusions.effective_spec(&spec);
        assert_eq!(effective.snat_source_cidrs, change.cidrs);
        assert!(
            spec.snat_source_cidrs.is_empty(),
            "the replicated reservation is still uncommitted"
        );
        Ok(())
    }
}
