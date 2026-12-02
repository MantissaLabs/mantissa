@0x8559383d2dee7751;

using import "topology.capnp".ClusterViewId;

interface Sync {
  getRootsForView @0 (req :ViewRequest) -> (roots :List(DomainRoot));
  # Phase 1 of anti-entropy: fetch per-domain MST roots for one explicit view.

  getRangesForView @1 (req :ViewRangesRequest) -> (ranges :List(DomainRangeSummary));
  # Phase 2 of anti-entropy: fetch digest summaries only for domains whose roots differ.

  openDeltaForView @2 (req :ViewOpenDeltaRequest);
  # Phase 3 of anti-entropy: stream only rows the requester is missing.
  # Client passes mismatched ranges, semantic digests for rows it already has,
  # and a DeltaSink it implements locally. Server streams domain-tagged chunks
  # containing only missing or different rows, then calls end() when done.
}

interface DeltaSink {
  pushChunk @0 (chunk :DeltaChunk) -> stream;
  # Server pushes chunks to this sink, library enforces backpressure.
  # Reconstructs or merges the stream into the local CRDT/MST structure.

  end @1 ();
  # Indicates that no more chunks will be written.
  # Once end() is received, it rehashes that subtree and re-evaluates
  # its cluster root.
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
  # Agent session/run registry domain.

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
  # Registry metadata and grants scoped to the active cluster view.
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
