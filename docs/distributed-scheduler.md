# Distributed Scheduler

This document explains how Mantissa schedules work now.

The important idea is that Mantissa does not replicate exact free-slot state
cluster-wide. Each node remains authoritative for its own local resource
inventory, while the rest of the cluster only sees a compact replicated digest
of that inventory.

That split lets the scheduler stay decentralized without paying the full cost
of cluster-wide remote inspection on every placement.

## Core Model

Mantissa scheduling is built from four pieces:

1. `SchedulerDigest` rows replicated through gossip and sync.
2. One deterministic rollout owner per service generation.
3. Lease preparation on the target node, where exact slots and GPUs are chosen.
4. Runtime-side lease commit or abort once the task is actually adopted.

In practice this means:

- candidate discovery is local and digest-driven,
- exact allocation is always local to the target node,
- failed shortlist guesses are retried as cheap lease prepares,
- workload rows are only materialized after a target node has accepted capacity.

## Data Authority

```mermaid
flowchart TB
    subgraph ReplicatedState[Cluster-wide replicated state]
        SV[1. Service generation]
        SD[2. Scheduler digests]
        NR[3. Readiness and topology filters]
        TK[6. Task specs with lease metadata]
    end

    subgraph OwnerState[Deterministic generation owner]
        PL[4. Shortlist candidates from replicated inputs]
        PR[5. prepareLeases on chosen target]
    end

    subgraph TargetState[Chosen target node authority]
        SS[Authoritative local scheduler snapshot]
        LS[Prepared lease with exact bindings]
        RS[Committed task-owned reservation]
    end

    subgraph RuntimeState[Target runtime]
        RT[Adopt replicated task and start workload]
    end

    SV --> PL
    SD --> PL
    NR --> PL
    PL --> PR
    PR --> SS
    SS --> LS
    LS --> TK
    TK --> RT
    RT -->|commit_task_lease| RS
    RS --> SS
    LS -->|abort or expiry| SS
```

Read the diagram top to bottom:

- replicated state tells the owner what should run and which nodes look viable,
- the target node alone chooses exact slots and GPUs,
- the replicated workload row publishes the accepted decision to the cluster,
- the runtime either commits that prepared lease or the lease expires and
  returns capacity locally.

## What Is Replicated

The scheduler does not replicate full slot maps.

Replicated:

- one compact digest per node,
- workload rows,
- service specs,
- readiness and topology inputs used to filter candidates.

Local-only:

- exact slot inventory,
- exact GPU inventory,
- prepared leases that have not been committed yet,
- lease expiry and reclamation.

This is the key boundary in the design. A stale digest can produce a bad
shortlist choice, but it cannot create a conflicting reservation because the
target node still validates and allocates locally.

## Scheduler Digest

Each node publishes a digest that summarizes coarse capacity:

- free slot count,
- free CPU and memory,
- largest free slot shape,
- free GPU counts grouped by runtime, model, total device memory and CUDA
  compute capability,
- whether Docker is ready to use its GPUs,
- the local snapshot version.

The planner checks how many devices match each request and subtracts those
devices when placing the rest of the batch. The worker checks its current
inventory and chooses the device IDs when preparing leases.

## Normal Scheduling Flow

```mermaid
sequenceDiagram
    participant SC as Service controller
    participant OW as Generation owner
    participant PL as Task planner
    participant TS as Target scheduler
    participant RS as Replicated workload store
    participant RT as Target runtime

    SC->>OW: Deploying service generation
    OW->>PL: Build start intents
    PL->>PL: Read local snapshot
    PL->>PL: Read replicated digests + readiness
    PL->>PL: Shortlist candidate nodes
    PL->>TS: prepareLeases(batch)
    TS->>TS: Choose exact slots and GPUs locally
    TS-->>PL: lease ids + exact bindings
    PL->>RS: Publish workload rows with lease metadata
    RT->>RS: Adopt replicated workload row
    RT->>TS: commit_task_lease(...)
    TS-->>RT: Reservation promoted to task-owned
    RT->>RT: Start runtime instance and manage lifecycle
```

## Large Service Deployment Sharding

Small service generations still use the direct owner launch path. The
generation owner builds pinned workload start requests, prepares capacity on
target nodes, and publishes the accepted workload rows.

For large generations, a single owner-to-every-target fanout becomes too much
work for one node. The sharded launch path keeps the same scheduling and lease
rules, but splits the owner fanout into deterministic coordinator batches.

The owner builds shards only when all of these are true:

- every start request has a pinned target node,
- every start request has a deterministic task id,
- every request belongs to one service generation,
- the unique target-node count reaches
  `replication.service_shard_target_threshold`.

The owner then partitions target nodes into stable target shards and sends each
bounded task batch to a selected coordinator. Each coordinator uses the normal
pinned workload start path for its assigned requests, so this does not
introduce a second scheduler or a second reservation model.

```mermaid
sequenceDiagram
    participant OW as Generation owner
    participant C1 as Shard coordinator A
    participant C2 as Shard coordinator B
    participant T1 as Target nodes in shard A
    participant T2 as Target nodes in shard B
    participant RS as Replicated workload store

    OW->>OW: Build deterministic shard plan
    OW->>C1: coordinateServiceShard(requests A)
    OW->>C2: coordinateServiceShard(requests B)
    C1->>T1: prepareLeases(batch)
    C2->>T2: prepareLeases(batch)
    T1-->>C1: accepted leases
    T2-->>C2: accepted leases
    C1->>RS: publish workload rows A
    C2->>RS: publish workload rows B
    C1-->>OW: started or reused specs A
    C2-->>OW: started or reused specs B
```

The important property is idempotence. If a coordinator request is retried, the
coordinator validates existing workload rows for the same deterministic task
ids and reuses them when they match the delegated request. That lets the owner
retry a failed coordinator handoff without creating duplicate replicas.

The sharding shape is intentionally simple:

```text
DeploymentShardPlan
  service_id
  service_epoch
  eligible_nodes
  target_peer_count
  target_shards[]

ServiceDeploymentShard
  shard_index
  coordinator_node_id
  target_node_ids[]

ServiceShardAssignmentRequest
  owner_node_id
  coordinator_node_id
  service_id
  service_epoch
  shard_index
  requests[]
```

`service_shard_target_size` caps how many target nodes belong to one target
shard. `service_shard_task_target_size` caps how many replica starts ride in
one coordinator request. Those are separate limits because a deployment can
target a small number of nodes with many replicas per node.

## Shard Failure Model

Shard coordination is a launch fanout optimization, not a durability layer.
Cluster-wide durability still comes from replicated service state, workload
rows, gossip, and MST sync.

If a remote coordinator handoff fails before the coordinator processes the
request, the generation stays `Deploying` and retries later. The owner can
reconstruct the same deterministic shard plan from replicated service state.

If the coordinator processes the request and the owner does not receive the
reply, a retry is still safe because the coordinator validates and returns the
existing matching workload rows. If target placement or reservation truly
fails, the normal workload start errors still decide whether deployment should
retry or fail.

## Why One Generation Owner Matters

Service generations are not executed by every node that notices a new
`Deploying` spec. Mantissa picks one deterministic owner for a given
`(service_id, service_epoch)` using rendezvous hashing.

That owner:

- resumes an incomplete initial deployment from persisted replica ids,
- resumes a redeploy from the stored `previous_generation`,
- waits for readiness once all replica ids are assigned.

This reduces competing rollout work and makes workload sets settle earlier,
which also helps workload-root convergence after large deployments.

## Candidate Selection

The planner now works in two stages.

First it places as much as it can locally from the exact local scheduler
snapshot.

Then it builds a bounded remote shortlist from observed digests:

1. skip unschedulable or unknown peers,
2. skip peers that cannot satisfy hard requirements,
3. prefer targeted peers when a task was pinned,
4. rank fresh digests above stale ones,
5. rank peers that have not just rejected prepares above backed-off peers.

The old detailed remote summary path is no longer part of the hot path.
`summary` remains a diagnostic surface only.

## Stale Digest and Retry Path

```mermaid
flowchart TD
    A[Planner reads local digest cache] --> B[Shortlist target node]
    B --> C[prepareLeases]
    C --> D{Target can satisfy batch?}
    D -->|Yes| E[Return prepared lease + bindings]
    D -->|No| F[Return structured rejection + current digest]
    F --> G[Update local digest cache immediately]
    F --> H[Apply short peer backoff]
    H --> I[Retry with next candidate]
    E --> J[Publish replicated workload row]
```

This is an important change. A stale shortlist miss is now a cheap rejection at
the resource-vector level instead of a stale exact-slot reservation failure.

## Lease Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Free
    Free --> Prepared: prepare_task_leases
    Prepared --> Reserved: commit_task_lease
    Prepared --> Free: abort_task_leases
    Prepared --> Free: lease expiry sweep
    Reserved --> Free: task stop / release
```

Prepared leases are durable enough to survive restart and short enough to
self-recover if the coordinator or runtime disappears.

## Why This Improved Post-deployment Stability

One effect of this design is that workload rows stop churning sooner after large
deployments.

The main reasons are:

1. remote placements do not materialize workload rows until `prepareLeases`
   succeeds,
2. the target node chooses exact bindings locally, so there are fewer stale
   slot-level retries,
3. structured rejections refresh digests immediately,
4. one deterministic owner executes each service generation.

When the active workload count is reached, nodes may still have different
workload roots because dissemination is incomplete, but the underlying
workload set is
usually already much more stable than before.

## Rebalance Handoff

Replica rebalance also uses a start-first handoff.

When a running slot is healthy but lives on the wrong node, Mantissa starts the
replacement on the preferred node first and only then lets the stale local
runtime drain away through reconciliation.

That ordering matters for networked services. The older stop-then-start flow
could temporarily remove a healthy attachment row before the replacement had
actually converged, which made backend attachment counts dip during retries.
Start-first handoff keeps the slot represented in attachment state throughout
the move and avoids a visible control-plane gap.

## Operational Implications

- `summary` is still available for operator diagnostics, but not for planning.
- Lease-held resources are real temporary capacity consumption and should be
  visible in scheduler diagnostics.
- A failed prepare does not imply a bug. It often means the local digest view
  was stale or another node won the race for that capacity.
- Prepared leases must always end in one of three states:
  - committed,
  - aborted,
  - expired.

## Code Map

Main files for this flow:

- `src/services/manager.rs`
- `src/services/manager/sharding.rs`
- `src/services/ownership.rs`
- `src/task/manager/planner.rs`
- `src/task/manager/reservation.rs`
- `src/task/manager/state.rs`
- `src/task/manager/remote_advisory.rs`
- `src/scheduler/mod.rs`
- `src/scheduler/digest.rs`
- `src/scheduler/service.rs`

Replication wiring:

- `src/gossip/mod.rs`
- `src/sync/mod.rs`
- `src/sync/delta.rs`
- `src/topology/mod.rs`

## Related Documents

- `docs/service-rollouts.md`
- `docs/cluster_view_gossip_sync.md`
- `docs/data-replication.md`
- `docs/stress-test.md`
