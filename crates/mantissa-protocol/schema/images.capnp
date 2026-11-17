@0xdc9f5954e61066e2;

struct ImageLease {
  id @0 :Data;
  # Private disk lease identifier scoped to this node.

  workloadId @1 :Data;
  # Workload whose recovery must retain this cache reference.

  taskEpoch @2 :UInt64;
  # Definition revision associated with this disk.

  launchAttempt @3 :UInt64;
  # Prevents a new attempt from reusing another attempt's writable inode.

  cacheKey @4 :Text;
  # Verified read-only base retained by this launch.

  diskBytes @5 :UInt64;
  # Reserved bytes for this launch's private writable disk.

  ready @6 :Bool;
  # Written durably before the disk can be passed to a VM backend.
}
