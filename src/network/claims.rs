//! Durable ownership of service VIPs and resolver addresses within an overlay.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use mantissa_store::codec::StoreValueCodec;
use mantissa_store::uuid_key::UuidKey;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use super::allocator::{OverlayAddressSlots, resolver_address_slots, vip_address_slots};
use super::types::NetworkSpecValue;
use crate::store::replicated::networks::NetworkAddressStore;

/// A service keeps its VIP across replica changes. A resolver belongs to the node that binds it.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
enum Owner {
    Service(String),
    Resolver(Uuid),
}

impl Owner {
    /// Converts the owner's hash to a preference in this address class.
    fn preferred_rank(&self, network: Uuid, slots: &OverlayAddressSlots) -> u128 {
        let hash = self.digest(network);
        let mut seed = [0; 16];
        seed.copy_from_slice(&hash.as_bytes()[..16]);
        slots.preferred_rank(u128::from_le_bytes(seed))
    }

    /// Gives each owner a repeatable first choice among the usable addresses.
    fn digest(&self, network: Uuid) -> blake3::Hash {
        let mut hash = blake3::Hasher::new();
        hash.update(network.as_bytes());
        match self {
            Self::Service(name) => hash.update(name.as_bytes()),
            Self::Resolver(node) => hash.update(node.as_bytes()).update(b"resolver"),
        };
        hash.finalize()
    }
}

/// Selects a resolver address on a node-local bridge. VXLAN resolvers share an overlay and
/// must also check this preference against the addresses issued to other nodes.
pub fn preferred_resolver_address(spec: &NetworkSpecValue, node: Uuid) -> Result<IpAddr> {
    let slots = resolver_address_slots(spec)?;
    anyhow::ensure!(
        slots.available() > 0,
        "network {} has no resolver addresses",
        spec.id
    );
    Ok(slots.address_at_rank(Owner::Resolver(node).preferred_rank(spec.id, &slots)))
}

/// The bridge uses the virtual MAC when answering ARP or NDP for a service address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceVip {
    pub address: IpAddr,
    pub mac: [u8; 6],
}

/// Records an issued address even after a partition reveals that another owner issued it too.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct AddressClaim {
    network: Uuid,
    owner: Owner,
    address: IpAddr,
}

/// The address domain replicates both overlay names and the grants used by NodePort publishers.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum NetworkAddressRecord {
    Overlay(AddressClaim),
    NodePort(super::snat::ownership::Grant),
    Domain(super::snat::ownership::Domain),
    Withdrawal(super::snat::ownership::Withdrawal),
}

impl NetworkAddressRecord {
    /// Key immutable records by content so concurrent writers preserve every transfer.
    pub(crate) fn key(&self) -> Result<UuidKey> {
        let digest = blake3::hash(&self.encode_store_value()?);
        Ok(UuidKey::from(Uuid::from_slice(&digest.as_bytes()[..16])?))
    }
}

impl StoreValueCodec for NetworkAddressRecord {
    /// Encodes the claim for Redb and MST replication.
    fn encode_store_value(&self) -> mantissa_store::Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|error| mantissa_store::error::Error::Other(error.to_string()).into())
    }

    /// Reads the same claim from local storage or a peer's delta.
    fn decode_store_value(bytes: &[u8]) -> mantissa_store::Result<Self> {
        let record: Self = serde_json::from_slice(bytes)
            .map_err(|error| mantissa_store::error::Error::Other(error.to_string()))?;
        if let Self::NodePort(grant) = &record {
            grant
                .validate()
                .map_err(|error| mantissa_store::error::Error::Other(error.to_string()))?;
        }
        Ok(record)
    }
}

/// An address with two owners stays unavailable. A cached DNS answer can still refer to either.
#[derive(Default)]
struct NetworkClaims {
    by_address: BTreeMap<IpAddr, Option<Owner>>,
    by_owner: BTreeMap<Owner, BTreeSet<IpAddr>>,
}

impl NetworkClaims {
    /// Adds an issued address and records any disagreement independently of arrival order.
    fn insert(&mut self, claim: &AddressClaim) {
        self.by_address
            .entry(claim.address)
            .and_modify(|owner| {
                if owner.as_ref() != Some(&claim.owner) {
                    *owner = None;
                }
            })
            .or_insert_with(|| Some(claim.owner.clone()));
        self.by_owner
            .entry(claim.owner.clone())
            .or_default()
            .insert(claim.address);
    }

    /// Reads the VIP and virtual MAC for the same DNS identity on every publisher.
    fn service(
        &self,
        network: Uuid,
        slots: &OverlayAddressSlots,
        name: &str,
    ) -> Option<ServiceVip> {
        let owner = Owner::Service(name.to_ascii_lowercase());
        let address = self.assigned(&owner, slots)?;
        let digest = owner.digest(network);
        let mut mac = [0; 6];
        mac[0] = 0x02;
        mac[1..].copy_from_slice(&digest.as_bytes()[4..9]);
        Some(ServiceVip { address, mac })
    }

    /// Two partitions can assign different addresses to the same owner. Both nodes use the
    /// lowest uncontested address after the merge and keep the other out of circulation.
    fn assigned(&self, owner: &Owner, slots: &OverlayAddressSlots) -> Option<IpAddr> {
        self.by_owner.get(owner)?.iter().copied().find(|address| {
            slots.contains(*address)
                && self.by_address.get(address).and_then(Option::as_ref) == Some(owner)
        })
    }

    /// Keeps existing assignments first. Only owners that need a new address compete for space.
    fn missing_claims(
        &self,
        network: Uuid,
        slots: &OverlayAddressSlots,
        owners: &BTreeSet<Owner>,
    ) -> Vec<AddressClaim> {
        let mut missing: BTreeSet<_> = owners
            .iter()
            .filter(|owner| self.assigned(owner, slots).is_none())
            .collect();
        if missing.is_empty() || slots.available() == 0 {
            return Vec::new();
        }

        // Each node asks for its own resolver. Plan replacements for all known resolver
        // conflicts together so the participants agree even when they reconcile concurrently.
        if missing
            .iter()
            .any(|owner| matches!(owner, Owner::Resolver(_)))
        {
            missing.extend(self.by_owner.keys().filter(|owner| {
                matches!(owner, Owner::Resolver(_)) && self.assigned(owner, slots).is_none()
            }));
        }

        // Store ranges of free ranks so even a nearly full IPv6 overlay needs work proportional
        // to the number of issued addresses. A reserved CIDR contains no ranks.
        let mut free = BTreeMap::from([(0, slots.available())]);
        for address in self.by_address.keys() {
            if let Some(rank) = slots.rank_of(*address) {
                take_rank(&mut free, rank);
            }
        }

        let mut claims = Vec::new();
        for owner in missing {
            let preferred = owner.preferred_rank(network, slots);
            let Some(rank) = take_rank(&mut free, preferred) else {
                break;
            };

            claims.push(AddressClaim {
                network,
                owner: owner.clone(),
                address: slots.address_at_rank(rank),
            });
        }
        claims
    }
}

/// Takes the first free rank at or after the preference, wrapping once at the end of the pool.
fn take_rank(free: &mut BTreeMap<u128, u128>, preferred: u128) -> Option<u128> {
    let (&start, &end) = free
        .range(..=preferred)
        .next_back()
        .filter(|(_, end)| preferred < **end)
        .or_else(|| free.range(preferred..).next())
        .or_else(|| free.first_key_value())?;
    let rank = if (start..end).contains(&preferred) {
        preferred
    } else {
        start
    };

    free.remove(&start);
    if start < rank {
        free.insert(start, rank);
    }
    if rank + 1 < end {
        free.insert(rank + 1, end);
    }
    Some(rank)
}

#[derive(Default)]
struct ClaimCache {
    generation: Option<u64>,
    networks: HashMap<Uuid, NetworkClaims>,
}

/// Shares one index and write lock between the resolver and service publishers on this node.
#[derive(Clone)]
pub struct AddressRegistry {
    store: NetworkAddressStore,
    cache: Arc<Mutex<ClaimCache>>,
}

impl AddressRegistry {
    /// Starts with an empty index. The first read restores any addresses issued before restart.
    pub fn new(store: NetworkAddressStore) -> Self {
        Self {
            store,
            cache: Arc::default(),
        }
    }

    /// Brings the local index up to date after anti-entropy receives another node's claims.
    fn refresh(&self, cache: &mut ClaimCache) -> Result<()> {
        let generation = self.store.change_clock();
        if cache.generation == Some(generation) {
            return Ok(());
        }

        let (rows, _) = self.store.load_all()?;
        cache.networks.clear();
        for (_, row) in rows {
            for record in row.as_slice() {
                let NetworkAddressRecord::Overlay(claim) = record else {
                    continue;
                };
                cache
                    .networks
                    .entry(claim.network)
                    .or_default()
                    .insert(claim);
            }
        }
        cache.generation = Some(generation);
        Ok(())
    }

    /// Commits new assignments together before any caller can advertise them. If a peer's
    /// delta arrives during the write, reconsider the combined claims before returning.
    async fn assign(
        &self,
        network: Uuid,
        slots: &OverlayAddressSlots,
        owners: &BTreeSet<Owner>,
    ) -> Result<tokio::sync::MutexGuard<'_, ClaimCache>> {
        let mut cache = self.cache.lock().await;
        loop {
            self.refresh(&mut cache)?;
            let index = cache.networks.entry(network).or_default();
            let claims = index.missing_claims(network, slots, owners);
            if claims.is_empty() {
                return Ok(cache);
            }

            let rows = claims
                .iter()
                .map(|claim| {
                    let record = NetworkAddressRecord::Overlay(claim.clone());
                    Ok((record.key()?, record))
                })
                .collect::<Result<Vec<_>>>()?;
            let generation = cache.generation;
            let saved = self
                .store
                .upsert_many_if(rows, |_, _, _| {
                    generation == Some(self.store.change_clock())
                })
                .await
                .context("save overlay address claims")?;
            if !saved {
                continue;
            }

            let current = self.store.change_clock();
            if generation.and_then(|previous| previous.checked_add(1)) == Some(current) {
                let index = cache.networks.entry(network).or_default();
                for claim in &claims {
                    index.insert(claim);
                }
                cache.generation = Some(current);
                return Ok(cache);
            }
        }
    }

    /// Reserves VIPs in canonical DNS-name order so every publisher with the same view agrees.
    pub async fn assign_services(
        &self,
        spec: &NetworkSpecValue,
        names: impl Iterator<Item = String>,
    ) -> Result<HashMap<String, ServiceVip>> {
        let slots = vip_address_slots(spec)?;
        let owners = names
            .map(|mut name| {
                name.make_ascii_lowercase();
                Owner::Service(name)
            })
            .collect();
        let cache = self.assign(spec.id, &slots, &owners).await?;
        let index = &cache.networks[&spec.id];
        let mut assignments = HashMap::with_capacity(owners.len());
        for owner in owners {
            if let Owner::Service(name) = owner
                && let Some(vip) = index.service(spec.id, &slots, &name)
            {
                assignments.insert(name, vip);
            }
        }
        Ok(assignments)
    }

    /// Returns only an uncontested VIP. DNS and NodePort read this same committed assignment.
    pub async fn service(&self, spec: &NetworkSpecValue, name: &str) -> Result<Option<ServiceVip>> {
        let slots = vip_address_slots(spec)?;
        let mut cache = self.cache.lock().await;
        self.refresh(&mut cache)?;

        Ok(cache
            .networks
            .get(&spec.id)
            .and_then(|index| index.service(spec.id, &slots, name)))
    }

    /// Keeps a disputed address away from publisher SNAT. A peer can still hold an answer
    /// that referred to either of the original owners.
    pub(super) async fn check_snat_reservation(
        &self,
        network: Uuid,
        blocks: &[super::defaults::CidrBlock],
    ) -> Result<()> {
        let mut cache = self.cache.lock().await;
        self.refresh(&mut cache)?;
        if let Some(claims) = cache.networks.get(&network) {
            for (address, owner) in &claims.by_address {
                if owner.is_none() && blocks.iter().any(|block| block.contains_address(*address)) {
                    anyhow::bail!(
                        "address {address} was issued to more than one owner on network {network}"
                    );
                }
            }
        }
        Ok(())
    }

    /// Issues the node's resolver address before a listener binds it or a task receives it.
    pub async fn resolver(&self, spec: &NetworkSpecValue, node: Uuid) -> Result<Option<IpAddr>> {
        if spec.driver.is_node_local() {
            return preferred_resolver_address(spec, node).map(Some);
        }

        let slots = resolver_address_slots(spec)?;
        let owner = Owner::Resolver(node);
        let owners = BTreeSet::from([owner.clone()]);
        let cache = self.assign(spec.id, &slots, &owners).await?;
        Ok(cache
            .networks
            .get(&spec.id)
            .and_then(|index| index.assigned(&owner, &slots)))
    }
}

#[cfg(test)]
mod tests;
