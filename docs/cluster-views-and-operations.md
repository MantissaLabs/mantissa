# Cluster Views and Topology Operations

Mantissa can split one cluster lineage into multiple active views and later
merge views back together. The implementation is intentionally simple and
durable: every node has one active view, topology operations are stored as
durable records, and startup replay resumes any non-finalized operation.

## Core Terms

### `ClusterId`

The long-lived lineage identifier.

### `ClusterViewId`

One concrete control-plane view inside that lineage, represented as:

- `cluster_id`
- `epoch`

In CLI output this appears as `CLUSTER_UUID@EPOCH`.

## Mental Model

At runtime, a node acts inside exactly one active `ClusterViewId`.

- gossip and full anti-entropy stay scoped to that active view,
- cluster operations change which view the node considers active,
- split operations also define which peers stay in-scope for the new view.

```mermaid
flowchart LR
    A[ClusterId] --> V1[View epoch 0]
    A --> V2[View epoch 1]
    A --> V3[View epoch 2]
```

For replication behavior across those boundaries, see
`docs/cluster_view_gossip_sync.md`.

## CLI Surface

Current cluster commands are:

- `mantissa clusters list`
- `mantissa clusters name <cluster-id> <name>`
- `mantissa clusters merge <source-cluster-id> <destination-cluster-id> [--dry-run] [--services rebalance|preserve] [--depends-on <operation-id>]...`
- `mantissa clusters split --cluster <cluster-id> --by gpu-vendor --values NVIDIA,AMD`
- `mantissa clusters split --interactive --left-name blue --right-name green`

`clusters list` shows known lineages, their latest visible epoch, and whether
the listed view is active on the local node.

## Durable Operation Model

Merge and split both persist a `ClusterOperationRecord` containing:

- operation id,
- kind (`Merge` or `Split`),
- stage,
- source view list,
- target view list,
- policy choices,
- human-readable details,
- split assignments when applicable.

A merge has no dependencies unless `--depends-on` is supplied. Use the flag
once for every unfinished operation that changes the merge's source or
destination cluster. The new merge waits for all listed operations to finalize.
If one of them aborts, the new merge also aborts. This gives every node the same
order when several merges are submitted at nearly the same time.

For example, if operations `OP_A` and `OP_B` build the two clusters consumed by
the next merge:

```sh
mantissa clusters merge <source-cluster-id> <destination-cluster-id> \
  --depends-on OP_A \
  --depends-on OP_B
```

Operation records live in:

- `src/topology/operation.rs`
- `src/store/cluster_operation_store.rs`

## Operation Lifecycle

The current implementation advances through a compact stage machine:

1. `Proposed`
2. `Prepared`
3. `Committed`
4. `Finalized`

If commit preconditions no longer match local state, the operation is marked
`Aborted`.

These stages are local crash-recovery bookkeeping, not acknowledgements from
other nodes and not a general distributed commit barrier. The operation's
source, targets, assignments, and policies are immutable intent. Any node that
sees that intent applies its own assignment idempotently.

A split involving replicated volumes has one stricter precondition. Every
source node must first receive the split record and converge its volume
metadata. The assignments must also match the current source node-count record.
This prevents an offline or recently joined source node from being omitted and
hiding a Raft group that the proposed assignments would divide. If a source
node is unavailable, the split aborts and can be submitted again after the node
returns or is removed from the source view.

The requester persists transition key material before new intent whenever it
can author that material. It then gossips only an availability hint. Receivers
pull the authoritative operation and key rows through the cluster-wide MST
Sync domains. Startup replay re-runs local unfinished work, so neither a crash
nor a missed gossip message strands the topology change.

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Prepared
    Prepared --> Committed
    Committed --> Finalized
    Proposed --> Aborted
    Prepared --> Aborted
```

The stage advancement code lives in:

- `src/topology/cluster_operations/progress.rs`

## Split Behavior

### Source View

The source view for a split must equal the local node's active view. Mantissa
does not start a split from a stale or purely remote view.

### Target Views

Split targets are named. Target `ClusterViewId` values are derived
deterministically from:

- the source lineage,
- the source epoch,
- the target name.

That keeps different nodes from inventing different target view ids for the
same split request.

### Selection Modes

The CLI supports:

- explicit interactive left/right assignment,
- filter-driven splits by resource fields such as GPU vendor, GPU model, CPU
  vendor, CPU brand, GPU count, CPU cores, CPU logical count, or total memory.

### Split Policies

Split stores both a service policy and a network policy.

Service policy:

- `partitioned` keeps the workloads assigned to each resulting view.
- `preserve` keeps service and ordinary workload rows in both views.

Network policy:

- `isolate`: prune out-of-scope network peer and attachment rows so overlays
  become partition-local.
- `preserve`: keep network runtime rows as-is.

### Agent sessions and snapshots

Under either service policy, a session that keeps a private disk stays in
the view containing its bound node. Other views discard local copies of
the session, its runs and their workloads. A merge restores visibility
through sync. The bound node continues to own the disk. If it is offline,
a peer can show the last known state but cannot accept another turn.

[Published snapshots](registry.md#agent-snapshots) follow the registry's
copy and key requirements. Each view can start independent children from
the same digest. Mounted volumes remain separate. If replica replacement
moved a volume away from an idle session, a split may leave the entire
volume group in another view. The session needs an eligible local copy
and a writer grant before its next turn can start.

### Replicated Volumes

A split may proceed only when each replicated-volume Raft group fits entirely
inside one target view. For example, a six-node cluster can be divided into
`{1, 2, 3}` and `{4, 5, 6}` when a volume's current members are `{1, 2, 3}`.
The same split is rejected when that volume's members are `{1, 2, 6}`.

Mantissa reads current membership from the Raft leader. It does not rely on the
original volume plan because replica replacement can move a group to different
nodes. Before accepting the split, Mantissa requires all of these facts:

- exactly three Raft voters and no learners;
- no joint Raft membership change;
- the three data copies equal the three voters;
- no replica replacement or recovery is active; and
- every group member is assigned to the same target view.

The `Proposed` split record temporarily stops new volume provisioning and Raft
membership changes. Mantissa then converges the operation record and all volume
metadata across every active source node, reads every group twice, and requires
the membership to remain unchanged. A per-volume lock makes the first read wait
for membership work that started before `Proposed` converged; later membership
work sees the split row and fails. Explicit assignments must include every
active source node, match the current source node count, and include no node
outside that view. Reads, writes, flushes, and ordinary attachment cleanup may
continue during this check.

Failure to prove these conditions aborts the split with a reason. The volume is
not changed, and replica repair resumes after the aborted record converges. The
operator can retry after provisioning, replacement, recovery, cleanup, or a
source-node outage has finished.

### Split Commit Effects

During a split, Mantissa pauses writes in the parent view before it removes
local replicas. It installs the target view's key, removes agent rows bound
to other targets, and applies the service and network policies. It then
persists the target view and excludes peers in other targets from normal
sync. It retains their credentials for cluster-wide repair.

## Merge Behavior

### Preconditions

A merge request must involve the local active view. Mantissa will not relay a
merge between two entirely remote views from an arbitrary third node.

### Merge Policy

The current merge policy only affects services:

- `rebalance`: nudge running services so reconciliation can rebalance replicas
  across the merged view.
- `preserve`: keep current service placement without extra merge-time nudges.

### Merge Commit Effects

When a merge commits locally, Mantissa:

1. imports and activates the destination master key, deferring local apply if
   its encrypted grant has not converged yet,
2. switches the local active view to the destination view,
3. clears any split-era excluded peer set,
4. optionally nudges services for post-merge rebalance.

No timeout changes an accepted merge into failure. Missing grants or an
offline destination are transient convergence conditions. Later cluster-wide
Sync retries the same durable intent. Existing grant rows identify nodes that
already hold each key and the lowest live holder republishes missing merge grants,
so an offline original issuer does not become a completion barrier.

## Transition Participants

Commit-time side effects are organized as transition participants. Today that
includes:

- split cluster-view boundaries,
- split task runtime pruning,
- split network runtime pruning,
- merge-time service rebalance nudges.

Relevant code:

- `src/cluster/coordinator.rs`
- `src/cluster/participant.rs`
- `src/cluster/transition.rs`
- `src/topology/service.rs`

## Operational Restrictions

Mantissa blocks many mutating actions while a non-dry-run topology operation is
still active. That currently includes:

- starting or stopping tasks,
- deploying or deleting services,
- submitting, cancelling, or deleting jobs,
- submitting agent sessions or agent input,
- creating or deleting networks,
- creating, importing, or deleting volumes,
- mutating secrets,
- starting another merge or split.

Peer joins are also rejected during active split operations so assignments do
not become ambiguous mid-transition.

## Startup Recovery

Startup performs these recovery steps:

1. restore the active cluster view;
2. restore the excluded peers saved atomically with that active view before
   replicated storage accepts connections;
3. restore cluster lineage names; and
4. replay any non-finalized cluster operations.

That means a restarted node cannot briefly reconnect its Raft or replica-data
transport to nodes in the other split child.

## Master-Key Retention and GC

Master-key deletion uses a convergent frontier rather than operation
acknowledgements:

1. the retired view must be durably visible,
2. the `Peers`, `ClusterViews`, and `SecretMasterKeys` roots must match every known
   cluster-wide peer,
3. only one non-retired master-key current scope may remain, so split partitions
   cannot infer global secret references from their local view,
4. the merged local view's `Secrets` root must match its active-view peers,
5. no visible secret may reference the key,
6. the retirement/key snapshot must remain locally observed for the configured
   retention window.

Restarting forgets the in-memory observation time and therefore extends
retention conservatively. Local wrapped key envelopes are retained, so a node
that was offline keeps its source key until it applies the transition. Terminal
operation intent is retained longer than the key cleanup window so late nodes
can still repair from the operation MST. Older terminal intents are compacted
only after the `Peers`, `ClusterViews`, `SecretMasterKeys`, and
`ClusterOperations` roots match every known cluster-wide peer. This frontier
proves the repair intent and its prerequisites have spread before deletion.
It is not an operation-completion acknowledgement.

## Code Map

- `src/cluster/view.rs`
- `src/topology/operation.rs`
- `src/topology/operation_rpc.rs`
- `src/topology/cluster_operations/progress.rs`
- `src/topology/service.rs`
- `crates/mantissa-client/src/clusters/*.rs`

## Related Documents

- `docs/cluster_view_gossip_sync.md`
- `docs/data-replication.md`
