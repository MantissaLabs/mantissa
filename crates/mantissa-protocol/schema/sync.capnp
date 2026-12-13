@0x8559383d2dee7751;

using import "topology.capnp".ClusterViewId;

interface Sync {
  getRootsForView @0 (req :ViewRequest) -> (roots :List(DomainRoot));
  # Compare MST roots for the requested view using the agreed root schema version.

  getRangesForView @1 (req :ViewRangesRequest) -> (ranges :List(DomainRangeSummary));
  # Request page digests for domains whose roots differ to locate the changed ranges.

  openDeltaForView @2 (req :ViewOpenDeltaRequest);
  # Supply the ranges that differ, digests of rows already held and a local
  # DeltaSink. The peer streams missing or changed rows to that sink.
}

interface DeltaSink {
  pushChunk @0 (chunk :DeltaChunk) -> stream;
  # Check the view and root schema version before merging the chunk's
  # registers and tombstones into the local store for its domain.

  end @1 ();
  # Signal completion even when the requested ranges produced no chunks.
}

enum Domain {
  peers @0;
  # Peer registry domain.

  workloads @1;
  # Workload registry domain.

  services @2;
  # Service registry domain.

  jobs @11;
  # Job registry domain.

  agents @12;
  # Session and run records with their causal clocks. Agent gossip tells
  # peers which node to ask for these updates.

  secrets @3;
  # Secret registry domain.

  networks @4;
  # Network registry domain.

  networkPeers @5;
  # Network peer registry domain.

  networkAttachments @6;
  # Network attachment registry domain.

  clusterViews @7;
  # Cluster view lineage metadata domain (names, future view-scoped metadata).

  volumes @8;
  # Volume registry domain.

  volumeNodes @9;
  # Volume node-state registry domain.

  schedulerDigests @10;
  # Compact per-node scheduler digest domain.

  secretMasterKeys @13;
  # Per-recipient encrypted secret master-key grants and activation metadata.

  ingressPools @14;
  # Replicated public ingress pool intent.

  clusterOperations @15;
  # Global split/merge operation ledger used to order cluster-view transitions.

  volumePlans @16;
  # Immutable bootstrap plans for replicated volumes.

  volumeGroupStatuses @17;
  # Latest reports copied from replicated-volume Raft groups.

  volumeCapacityRequests @18;
  # Latest desired capacity for replicated volume generations.

  networkAddresses @20;
  # Issued service and resolver addresses survive partitions and reconcile through this domain.

  registryCatalog @19;
  # Tags, grants, guest approvals and image holder assignments for this view.
  # Workers fetch image contents separately from the holders.
}

struct PageRange {
  start @0 :Data;
  # Inclusive range start key (raw bytes).

  end   @1 :Data;
  # Inclusive range end key (raw bytes).

  hash  @2 :Data;
  # Digest of the range contents, or empty for a requested key interval.
}

struct PageRangeSummary {
  ranges @0 :List(PageRange);
  # Summary ranges describing a domain subtree or requested key intervals.
}

struct DeltaChunk {
  domain @0 :Domain;
  # Domain the delta applies to.

  regs   @1 :List(RegItem);
  # Register updates for the chunk.

  tombs  @2 :List(TombItem);
  # Tombstone updates for the chunk.

  view   @3 :ClusterViewId;
  # Cluster view identifier associated with this delta.

  rootSchemaVersion @4 :UInt32 = 1;
  # Semantic root schema version associated with this delta.
}

struct DomainRoot {
  domain  @0 :Domain;
  # Domain identifier.

  rootDigest @1 :Data;
  # Raw XXHash128 MST root digest bytes.

  view    @2 :ClusterViewId;
  # Cluster view identifier associated with this root.

  rootSchemaVersion @3 :UInt32 = 1;
  # Semantic root schema version associated with this root.

  tombstonePruneFrontiers @4 :List(TombstonePruneFrontier);
  # Origin-local tombstone sequences this peer has safely pruned.
}

struct DomainRangeSummary {
  domain  @0 :Domain;
  # Domain identifier.

  summary @1 :PageRangeSummary;
  # Range summary for the domain.

  view    @2 :ClusterViewId;
  # Cluster view identifier associated with this range summary.

  rootSchemaVersion @3 :UInt32 = 1;
  # Semantic root schema version associated with this range summary.
}

struct DomainWant {
  domain @0 :Domain;
  # Domain identifier.

  want   @1 :PageRangeSummary;
  # Desired ranges for delta streaming.

  view   @2 :ClusterViewId;
  # Cluster view identifier expected by the requester.

  rootSchemaVersion @3 :UInt32 = 1;
  # Semantic root schema version expected by the requester.

  have @4 :List(RowDigest);
  # Semantic row digests already held by the requester inside the desired ranges.
}

struct RowDigest {
  key @0 :Data;
  # Raw encoded row key.

  digest @1 :Data;
  # Fixed-width digest of the versioned MST entry for this key.
}

struct RegItem {
  key @0 :Data;
  # Raw key bytes.

  reg @1 :Data;
  # Domain adapter register payload.
}

struct TombItem {
  key @0 :Data;
  # Raw key bytes.

  ts  @1 :UInt64;
  # Origin-local tombstone sequence.

  originActor @2 :Data;
  # Stable actor bytes for the node that allocated `ts`.
}

struct TombstonePruneFrontier {
  originActor @0 :Data;
  # Stable actor bytes for the node that allocated the tombstone sequence.

  sequence @1 :UInt64;
  # Highest origin-local tombstone sequence known to be safely pruned.
}

struct ViewRequest {
  view @0 :ClusterViewId;
  # Requested cluster view identifier.

  rootSchemaVersion @1 :UInt32 = 1;
  # Requested semantic root schema version expected by the requester.
}

struct ViewRangesRequest {
  view    @0 :ClusterViewId;
  # Requested cluster view identifier.

  domains @1 :List(Domain);
  # Domains to summarize.

  rootSchemaVersion @2 :UInt32 = 1;
  # Requested semantic root schema version expected by the requester.
}

struct ViewOpenDeltaRequest {
  view  @0 :ClusterViewId;
  # Requested cluster view identifier.

  wants @1 :List(DomainWant);
  # Desired ranges per domain.

  sink  @2 :DeltaSink;
  # Sink receiving the streamed delta.

  rootSchemaVersion @3 :UInt32 = 1;
  # Requested semantic root schema version expected by the requester.
}
