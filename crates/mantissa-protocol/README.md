# mantissa-protocol

Mantissa nodes, clients and guests share the [Cap'n Proto schemas](schema/).
[build.rs](build.rs) compiles them into Rust bindings that [lib.rs](src/lib.rs)
exposes to the workspace.

## Finding a schema

| Area | Schemas |
| --- | --- |
| Connections and node diagnostics | `server`, `rest`, `node`, `info`, `health` |
| Membership and replication | `topology`, `gossip`, `sync`, `store`, `raft` |
| Scheduling and execution | `scheduling`, `workload`, `task`, `services`, `jobs`, `agents` |
| Runtime recovery and guest control | `runtime`, `firecracker`, `guest`, `images` |
| Cluster resources | `registry`, `secrets`, `network`, `ingress`, `volumes` |

For registry administration, start with `ClusterSession.getRegistryAdmin` in
[server.capnp](schema/server.capnp). Only local admin sessions can obtain this
capability. [registry.capnp](schema/registry.capnp) describes grants, image
imports and retirement, and Firecracker guest selection.

## Usage

Client code can use the aliases exported by this crate.

```rust,no_run
use mantissa_protocol::server::ServerClient;
use mantissa_protocol::topology::TopologyClient;

fn accepts_clients(_server: ServerClient, _topology: TopologyClient) {}
```

Generated readers expose the fields declared in the schema. For example,
[TopologyEvent](schema/topology.capnp) uses an enum to identify a departure.

```rust,no_run
use mantissa_protocol::topology::topology_event;

/// Distinguish an explicit departure from a temporary loss of contact.
fn left_cluster(event: topology_event::Reader<'_>) -> Result<bool, capnp::NotInSchema> {
    Ok(event.get_event()? == topology_event::EventType::Remove)
}
```

## Stability

This crate follows the Mantissa release version. Update the schema and the
code that reads and writes its messages in the same change.
