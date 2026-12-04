@0xd8f2cf443414f2a5;

# The replicated store and its peers use the same row to exchange a multi-value register.
struct MvRegRow {
  entries @0 :List(MvRegEntry);
  # Concurrent versions of the value for one key.
}

struct MvRegEntry {
  clock @0 :List(ClockEntry);
  # Writes observed by the node that produced this version, including its own write.

  value @1 :Data;
  # Value encoded by the store for this domain. Service events carry an encoded ServiceSpec.
}

struct TombstoneRow {
  sequence @0 :UInt64;
  # Origin-local tombstone sequence.

  originActor @1 :Data;
  # Stable actor bytes for the node that allocated `sequence`.

  observedAtUnixMs @2 :UInt64;
  # Local Unix millisecond timestamp for the first observation on this node.
}

struct ClockEntry {
  actor @0 :Data;
  # Actor identifier bytes. Mantissa replicated stores use 16-byte UUIDs.

  counter @1 :UInt64;
  # Number of writes by this actor observed for the key.
}
