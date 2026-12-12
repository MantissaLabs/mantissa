use crate::agents::registry::compare_agent_records;
use crate::agents::types::AgentRecordValue;
use crate::store::replicated::open::open_arc_store;
use mantissa_store::adapter::{CompactingStoreMvRegAdapterSorted, MvRegCompactionRanker};
use mantissa_store::hash::XXHash128;
use mantissa_store::mst_store::CrdtMstStore;
use mantissa_store::mvreg::MvRegEntry;
use mantissa_store::table_set::TableSet;
use mantissa_store::uuid_key::UuidKey;
use std::cmp::Ordering;
use std::sync::Arc;
use uuid::Uuid;

/// Redb table names used by the replicated agent store.
pub struct AgentTables;

impl TableSet for AgentTables {
    const VALUES: &'static str = "agent_values";
    const TOMBS: &'static str = "agent_tombs";
    const TOMBS_BY_OBSERVED: &'static str = "agent_tombs_by_observed";
    const META: &'static str = "agent_meta";
}

/// Compaction must keep the same complete record that the controller would read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRecordCompactionRank(AgentRecordValue);

impl Ord for AgentRecordCompactionRank {
    /// Share the lifecycle ordering and full record tie break with registry reads.
    fn cmp(&self, other: &Self) -> Ordering {
        compare_agent_records(&self.0, &other.0)
    }
}

impl PartialOrd for AgentRecordCompactionRank {
    /// Every pair of concurrent records has a deterministic winner.
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Supplies the agent ordering to the shared MVReg adapter.
pub struct AgentCompactionRank;

impl MvRegCompactionRanker<AgentRecordValue, Uuid> for AgentCompactionRank {
    type Rank = AgentRecordCompactionRank;

    /// Retain the full value so equal versions are resolved independently of arrival order.
    fn rank(entry: &MvRegEntry<AgentRecordValue, Uuid>) -> Self::Rank {
        AgentRecordCompactionRank(entry.value().clone())
    }
}

/// Store adapter for agent registers with domain-aware compaction enabled.
pub type AgentRegAdapter =
    CompactingStoreMvRegAdapterSorted<UuidKey, AgentRecordValue, Uuid, AgentCompactionRank>;

pub type AgentStoreInner = CrdtMstStore<AgentRegAdapter, XXHash128, AgentTables>;

pub type AgentStore = Arc<AgentStoreInner>;

/// Opens the replicated agent store for one local actor identifier.
pub fn open_agent_store(
    db: Arc<mantissa_store::database::Database>,
    actor: Uuid,
) -> std::io::Result<AgentStore> {
    open_arc_store(db, actor, |db, actor| {
        AgentStoreInner::builder(db, actor)
            .with_preserve_local_tombs(true)
            .build()
    })
}
