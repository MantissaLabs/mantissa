@0x8ddfac9670d583d3;

interface Health {
  # Peers use indirect probes to check whether a failure is local to one path.

  ping @0 () -> (ok :Bool, now :UInt64, rootDigest :Data);
  # A successful reply includes the peer's Unix time in seconds and the 16-byte
  # root digest of its membership tree so the caller can detect divergence.

  indirectPing @1 (targetId :Data, timeoutMs :UInt64) -> (ok :Bool);
  # Ask this node to probe the peer identified by a 16-byte UUID on the caller's
  # behalf. A zero timeout still allows one millisecond for the probe.
}

enum NodeStatus {
  unknown @0;
  # The local health monitor has no observation for this peer.

  alive @1;
  # A successful probe or a new liveness report confirmed reachability.

  suspect @2;
  # Probes have failed long enough to start the suspicion timer.

  down @3;
  # The suspicion timer expired without evidence that the peer recovered.

  degraded @4;
  # Reserved for a reachable peer whose replicated state needs repair.
}
