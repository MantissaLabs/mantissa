use redb::TableDefinition;

/// Sorts deletions by origin actor, deletion sequence, and the deleted row's key.
pub type TombstoneIndexKey<'a> = (&'a [u8], u64, &'a [u8]);

pub trait TableSet {
    const VALUES: &'static str;
    const TOMBS: &'static str;
    const TOMBS_BY_OBSERVED: &'static str;
    const META: &'static str;

    #[inline]
    fn values() -> TableDefinition<'static, &'static [u8], &'static [u8]> {
        TableDefinition::new(Self::VALUES)
    }

    #[inline]
    fn tombs() -> TableDefinition<'static, &'static [u8], &'static [u8]> {
        TableDefinition::new(Self::TOMBS)
    }

    /// Keeps the index's existing table name so it can be rebuilt in place.
    fn tombstone_index() -> TableDefinition<'static, TombstoneIndexKey<'static>, u64> {
        TableDefinition::new(Self::TOMBS_BY_OBSERVED)
    }

    #[inline]
    fn meta() -> TableDefinition<'static, &'static str, u64> {
        TableDefinition::new(Self::META)
    }
}
