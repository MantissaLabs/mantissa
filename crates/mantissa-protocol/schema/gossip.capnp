@0xbfbfd4615e1d9b8a;

using import "topology.capnp".TopologyEvent;
using import "topology.capnp".ClusterViewId;
using Workload = import "workload.capnp";
using import "jobs.capnp".JobEvent;
using import "agents.capnp".AgentEvent;
using import "services.capnp".ServiceEvent;
using import "network.capnp".NetworkEvent;
using import "secrets.capnp".SecretEvent;
using import "secrets.capnp".SecretMasterKeySyncRecord;
using import "scheduling.capnp".SchedulerDigestEvent;
using import "volumes.capnp".VolumeEvent;

interface Gossip {
  gossip @0 (messages :MessageList) -> ();
  # Deliver a batch of changes to a peer. Periodic sync repairs missed updates.
}

struct MessageList {
  messages @0 :List(GossipMessage);
  # The receiver checks the view and message ID separately for each entry.
}

struct GossipMessage {
  id @0 :Data;
  # Relays preserve this 16-byte UUID so a peer can discard duplicate deliveries.

  view @7 :ClusterViewId;
  # Ignore updates from other views except for cluster names, transition notices,
  # workload removals and secret master key records.

  union {
    void @1 :Void;
    # Exercise delivery without changing cluster state.

    topology @2 :TopologyEvent;
    # Announce a membership change, a node update or new cluster metadata.

    workload @3 :Workload.WorkloadEvent;
    # Carry workload changes, group admission decisions or service progress.

    service @4 :ServiceEvent;
    # Merge service versions using their vector clocks to keep concurrent writes.

    job @10 :JobEvent;
    # Deliver a job record or identify the record to remove.

    agent @11 :AgentEvent;
    # Identify the node that committed the change. Even after a relay, peers
    # request session and run records from that node through MST sync.

    network @5 :NetworkEvent;
    # Update a network definition or a peer's state on that network.

    secret @6 :SecretEvent;
    # Carry an encrypted secret record or the UUID of a removed secret.

    volume @8 :VolumeEvent;
    # Update a volume definition, replica plan, capacity request or status report.

    schedulerDigest @9 :SchedulerDigestEvent;
    # Update or remove one node's resource summary for placement decisions.

    secretMasterKey @12 :SecretMasterKeySyncRecord;
    # Distribute a key descriptor, an encrypted grant or the view's current key ID.

    registryCatalogChanged @13 :Void;
    # Trigger catalog repair within the sender's view. Sync transfers the rows.
  }
}

struct Void {
  # Empty payload for messages that carry only an ID and a view.
}
