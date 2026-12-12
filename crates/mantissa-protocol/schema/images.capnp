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

  union {
    preparing @6 :Void;
    # Recovery removes incomplete copies and disks pending deletion.

    writable @7 :Void;
    # Only the recorded launch may mount this disk.

    retained @8 :Void;
    # The guest flushed the disk and the VMM exited. Verification can resume.

    verified @9 :Text;
    # Expected SHA-256 digest when copying this disk for another run.
  }

  sessionId @10 :Data;
  # Empty for ordinary launches. The producing run uses workloadId.

  restoreRunId @11 :Data;
  # A retry must copy the same source. Empty selects the base image.

  volumes @12 :List(VolumeGeneration);
  # Replicated drives used by this session, in mount order. A later turn
  # must open the same generations before it can reuse the private disk.
}

struct VolumeGeneration {
  volumeId @0 :Data;
  # Stable UUID of the replicated volume, independent of its display name.

  generation @1 :UInt64;
  # A destructive rebuild changes this value. Ordinary writes preserve it.
}
