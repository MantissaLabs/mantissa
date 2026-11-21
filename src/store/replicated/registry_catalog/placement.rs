use super::CatalogError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

/// Keeps each placement small enough to replicate as one catalog row.
pub const MAX_REPLICAS: u16 = 32;

/// Defines holder eligibility and the policy for newly allocated repositories.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct RegistryStorageConfig {
    pub enabled: bool,
    pub replicas: u16,
    pub read_cache_bytes: u64,
}

impl Default for RegistryStorageConfig {
    /// Every normal daemon can store registry data and new repositories get two copies.
    fn default() -> Self {
        Self {
            enabled: true,
            replicas: 2,
            read_cache_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

impl RegistryStorageConfig {
    /// Bounds the holder list before startup uses it to allocate repositories.
    pub fn validate(&self) -> Result<(), CatalogError> {
        if !(1..=MAX_REPLICAS).contains(&self.replicas) {
            return Err(CatalogError::ReplicaCount);
        }

        Ok(())
    }
}

/// Describes a member's current capacity on the filesystem used by its registry.
pub struct StorageCandidate {
    pub node: Uuid,
    pub available_bytes: u64,
    pub failure_domain: Option<String>,
}

/// Records the holder set and required copies that were chosen for this repository.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct RepositoryPlacement {
    pub revision: u64,
    pub required_replicas: u16,
    pub holders: BTreeSet<Uuid>,
    pub owner: Uuid,
}

impl RepositoryPlacement {
    /// Checks that the persisted holder set satisfies its recorded durability policy.
    pub(super) fn validate(&self) -> Result<(), CatalogError> {
        if !(1..=MAX_REPLICAS).contains(&self.required_replicas) {
            return Err(CatalogError::ReplicaCount);
        }
        if self.holders.is_empty() || self.holders.len() > usize::from(self.required_replicas) {
            return Err(CatalogError::InsufficientHolders);
        }
        if !self.holders.contains(&self.owner) {
            return Err(CatalogError::PlacementConflict);
        }

        Ok(())
    }

    /// Chooses stable holders while spreading copies across the available failure domains.
    pub(super) fn select(
        repository: &str,
        required_replicas: u16,
        needed_bytes: u64,
        candidates: &[StorageCandidate],
    ) -> Result<Self, CatalogError> {
        if !(1..=MAX_REPLICAS).contains(&required_replicas) {
            return Err(CatalogError::ReplicaCount);
        }
        let replicas = usize::from(required_replicas);
        let mut by_domain = HashMap::new();
        let mut eligible = Vec::new();
        for candidate in candidates {
            if candidate.available_bytes < needed_bytes.max(1) {
                continue;
            }

            let rank = Rank::new(repository, candidate.node);
            if let Some(domain) = candidate.failure_domain.as_deref() {
                let best = by_domain.entry(domain).or_insert(rank);
                *best = (*best).max(rank);
            }
            eligible.push(rank);
        }

        if eligible.len() < replicas {
            return Err(CatalogError::InsufficientHolders);
        }

        let mut holders = highest(by_domain.into_values().collect(), replicas);
        let remaining = replicas - holders.len();
        if remaining != 0 {
            eligible.retain(|rank| !holders.contains(&rank.node));
            holders.extend(highest(eligible, remaining));
        }

        // Rank the selected holders so repository owners are spread across nodes as well.
        let owner = holders
            .iter()
            .map(|node| Rank::new(repository, *node))
            .max()
            .map(|rank| rank.node)
            .ok_or(CatalogError::InsufficientHolders)?;
        let placement = Self {
            revision: 0,
            required_replicas,
            holders,
            owner,
        };
        placement.validate()?;

        Ok(placement)
    }
}

/// Names the old and new holder sets while a surviving holder copies and verifies the repository.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct HolderReplacement {
    pub previous: RepositoryPlacement,
    pub next: RepositoryPlacement,
}

impl HolderReplacement {
    /// Requires a surviving coordinator and preserves both the recorded policy and copy count.
    pub(crate) fn validate(&self) -> Result<(), CatalogError> {
        self.previous.validate()?;
        self.next.validate()?;
        if self.previous.revision.checked_add(1) != Some(self.next.revision) {
            return Err(CatalogError::PlacementConflict);
        }
        if self.previous.required_replicas != self.next.required_replicas {
            return Err(CatalogError::PlacementConflict);
        }
        if self.previous.holders.len() != self.next.holders.len() {
            return Err(CatalogError::InsufficientHolders);
        }
        if !self.previous.holders.contains(&self.next.owner) {
            return Err(CatalogError::PlacementConflict);
        }

        Ok(())
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Rank {
    score: [u8; 32],
    node: Uuid,
}

impl Rank {
    /// Scores one candidate consistently on all members, independent of iteration order.
    fn new(repository: &str, node: Uuid) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"mantissa registry placement\0");
        hash.update(repository.as_bytes());
        hash.update([0]);
        hash.update(node.as_bytes());

        Self {
            score: hash.finalize().into(),
            node,
        }
    }
}

/// Keeps only the highest-ranked candidates without sorting the whole cluster.
fn highest(mut ranked: Vec<Rank>, count: usize) -> BTreeSet<Uuid> {
    if ranked.len() > count {
        ranked.select_nth_unstable_by(count, |left, right| right.cmp(left));
        ranked.truncate(count);
    }

    ranked.into_iter().map(|rank| rank.node).collect()
}
