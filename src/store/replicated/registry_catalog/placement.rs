use super::{CatalogError, RegistryCatalog, Row};
use crate::cluster::ClusterViewId;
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
    /// A retry can see either side of activation, but must preserve any unrelated placement.
    pub(crate) fn includes(&self, placement: &RepositoryPlacement) -> bool {
        placement == &self.previous || placement == &self.next
    }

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

/// Only an agreed placement can be expanded or used to plan a new replacement.
pub(crate) enum PlacementRepair {
    Active(RepositoryPlacement),
    Resume(HolderReplacement),
}

impl RegistryCatalog {
    /// Selects the work a holder can safely do after sync. A pending replacement
    /// must go through inventory verification and activation again.
    pub(crate) async fn placement_for_repair(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> super::Result<Option<PlacementRepair>> {
        mantissa_registry::validate_repository(repository)?;
        let partition = self.partition(view)?;
        let generation = partition.store.change_clock();
        let mut placements = partition.placements(repository)?;
        let Some(mut current) = placements.pop_first() else {
            return Ok(None);
        };

        // A returning holder can bring back the previous placement after a
        // peer activated the next one. Resume only the exact recorded pair.
        if let Some((plan, complete)) = self.replacement_at(view, repository, current.revision)? {
            if plan.previous != current {
                return Err(CatalogError::PlacementConflict);
            }

            if placements.is_empty() || !complete {
                if placements.iter().any(|other| other != &plan.next) {
                    return Err(CatalogError::PlacementConflict);
                }

                return Ok(Some(PlacementRepair::Resume(plan)));
            }

            current = plan.next;
        }

        if placements.is_empty() {
            // Sync may have delivered the new placement before completion.
            if let Some(revision) = current.revision.checked_sub(1)
                && let Some((plan, false)) = self.replacement_at(view, repository, revision)?
            {
                if plan.next != current {
                    return Err(CatalogError::PlacementConflict);
                }

                return Ok(Some(PlacementRepair::Resume(plan)));
            }

            return Ok(Some(PlacementRepair::Active(current)));
        }

        // Placements sort by revision. Check every observed value so a competing
        // holder set at any revision keeps this repository unavailable.
        for observed in placements {
            self.verify_replacements(view, repository, current, &observed)?;
            current = observed;
        }

        // Check the catalog under the store lock because sync can change either
        // the plans or the placements. A normal register write includes every
        // observed clock, so replaying the old write cannot restore it.
        let row = Row::Placement {
            repository: repository.to_owned(),
            placement: current,
        };
        let changed = partition
            .store
            .update_value(&row.key(), |_| {
                (partition.store.change_clock() == generation).then_some(row)
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(None)
    }

    /// Follows completed plans between two observed placements. A returning
    /// holder may have missed several replacements while it was offline.
    fn verify_replacements(
        &self,
        view: ClusterViewId,
        repository: &str,
        mut current: RepositoryPlacement,
        observed: &RepositoryPlacement,
    ) -> super::Result<()> {
        for revision in current.revision..observed.revision {
            let Some((replacement, true)) = self.replacement_at(view, repository, revision)? else {
                return Err(CatalogError::PlacementConflict);
            };
            if replacement.previous != current {
                return Err(CatalogError::PlacementConflict);
            }

            current = replacement.next;
        }

        if current != *observed {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::ClusterViewState;
    use mantissa_store::database::Database;
    use mantissa_store::mvreg::MvReg;

    const REPOSITORY: &str = "examples/review";
    const OWNER: Uuid = Uuid::from_u128(1);
    const RETURNING: Uuid = Uuid::from_u128(2);
    const SPARE: Uuid = Uuid::from_u128(3);

    /// Opens an isolated catalog so the test controls when each peer's writes arrive.
    fn open_catalog(directory: &tempfile::TempDir) -> anyhow::Result<RegistryCatalog> {
        let database = Database::create(directory.path().join("state.redb"))?;
        let view = ClusterViewState::new(ClusterViewId::legacy_default());

        Ok(RegistryCatalog::new(
            &database,
            view,
            OWNER,
            RegistryStorageConfig::default(),
        )?)
    }

    /// Keeps the same owner as other holders leave and join over several revisions.
    fn placement(revision: u64, other: Uuid) -> RepositoryPlacement {
        RepositoryPlacement {
            revision,
            required_replicas: 2,
            holders: [OWNER, other].into(),
            owner: OWNER,
        }
    }

    /// Delivers an independent write through the same register merge used by catalog sync.
    async fn receive(catalog: &RegistryCatalog, actor: Uuid, row: Row) -> anyhow::Result<()> {
        let partition = catalog.partition(ClusterViewId::legacy_default())?;
        let key = row.key();
        let mut register = MvReg::new();
        register.write(actor, row);

        partition
            .store
            .apply_delta_chunk_update_mst(vec![(key, register)], Vec::new())
            .await?;

        Ok(())
    }

    /// Checks that a delayed completion connects two placements even after the
    /// register has dropped the intermediate placement.
    #[tokio::test]
    async fn registry_repair_waits_for_each_completed_replacement() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = open_catalog(&directory)?;
        let view = ClusterViewId::legacy_default();
        let first = HolderReplacement {
            previous: placement(0, RETURNING),
            next: placement(1, SPARE),
        };
        let second = HolderReplacement {
            previous: first.next.clone(),
            next: placement(2, Uuid::from_u128(4)),
        };

        catalog
            .install_placement(view, REPOSITORY, second.previous.clone())
            .await?;
        catalog.replace_placement(view, REPOSITORY, &second).await?;
        catalog
            .finish_replacement(view, REPOSITORY, &second)
            .await?;

        let old = Row::Placement {
            repository: REPOSITORY.to_owned(),
            placement: first.previous.clone(),
        };
        receive(&catalog, RETURNING, old.clone()).await?;

        assert!(
            matches!(
                catalog.placement_for_repair(view, REPOSITORY).await,
                Err(CatalogError::PlacementConflict)
            ),
            "a greater revision cannot fill in a missing replacement"
        );

        let pause = Row::Replacement {
            repository: REPOSITORY.to_owned(),
            replacement: first.clone(),
            complete: false,
        };
        receive(&catalog, SPARE, pause).await?;

        assert!(
            matches!(
                catalog.placement_for_repair(view, REPOSITORY).await,
                Err(CatalogError::PlacementConflict)
            ),
            "a write pause cannot confirm activation"
        );

        // The spare can still advertise the pause after the owner recorded completion.
        let completion = Row::Replacement {
            repository: REPOSITORY.to_owned(),
            replacement: first,
            complete: true,
        };
        receive(&catalog, OWNER, completion).await?;

        catalog.placement_for_repair(view, REPOSITORY).await?;

        let expected = [second.next].into();
        assert_eq!(catalog.placements(view, REPOSITORY)?, expected);
        assert!(catalog.repositories_for_holder(view, RETURNING)?.is_empty());

        receive(&catalog, RETURNING, old).await?;
        assert_eq!(
            catalog.placements(view, REPOSITORY)?,
            expected,
            "replaying the old write must not require another repair"
        );

        Ok(())
    }

    /// Sync can deliver a conflict while the coordinator waits for acknowledgements.
    /// Neither a retry nor a delayed completion may erase the competing record.
    #[tokio::test]
    async fn registry_repair_preserves_competing_placements_and_plans() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = open_catalog(&directory)?;
        let view = ClusterViewId::legacy_default();
        let plan = HolderReplacement {
            previous: placement(0, RETURNING),
            next: placement(1, SPARE),
        };

        let other_owner = RepositoryPlacement {
            owner: RETURNING,
            ..plan.previous.clone()
        };
        let other_plan = HolderReplacement {
            previous: plan.previous.clone(),
            next: placement(1, Uuid::from_u128(4)),
        };
        for (repository, observed, proposal) in [
            ("different-owner", other_owner, None),
            ("different-target", other_plan.next.clone(), None),
            ("competing-plan", plan.previous.clone(), Some(other_plan)),
        ] {
            catalog
                .install_placement(view, repository, plan.previous.clone())
                .await?;
            catalog.replace_placement(view, repository, &plan).await?;

            if let Some(replacement) = proposal {
                let pause = Row::Replacement {
                    repository: repository.to_owned(),
                    replacement,
                    complete: false,
                };
                receive(&catalog, RETURNING, pause).await?;
            }

            let late = Row::Placement {
                repository: repository.to_owned(),
                placement: observed.clone(),
            };
            receive(&catalog, RETURNING, late).await?;

            assert!(
                matches!(
                    catalog.placement_for_repair(view, repository).await,
                    Err(CatalogError::PlacementConflict)
                ),
                "a pending plan must not resume for {repository}"
            );
            assert!(
                matches!(
                    catalog.finish_replacement(view, repository, &plan).await,
                    Err(CatalogError::PlacementConflict)
                ),
                "activation must recheck both registers for {repository}"
            );

            let completion = Row::Replacement {
                repository: repository.to_owned(),
                replacement: plan.clone(),
                complete: true,
            };
            receive(&catalog, SPARE, completion).await?;

            assert!(
                matches!(
                    catalog.placement_for_repair(view, repository).await,
                    Err(CatalogError::PlacementConflict)
                ),
                "repair must reject {repository}"
            );
            assert_eq!(
                catalog.placements(view, repository)?,
                [observed, plan.next.clone()].into(),
                "repair must preserve both values for {repository}"
            );
        }

        Ok(())
    }
}
