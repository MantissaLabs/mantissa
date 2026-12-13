@0xe1216f1c7fd3d347;

using Workload = import "workload.capnp";
using Topology = import "topology.capnp";

struct InstanceRecord {
  workloadId @0 :Data;
  # Workload whose runtime resources this node owns.

  taskEpoch @1 :UInt64;
  # Workload revision associated with this launch.

  launchId @2 :Data;
  # Distinguishes separate attempts for the same workload.

  backendKind @3 :Text;
  # Selects the backend for inspection, cleanup, and decoding backendState.

  handle @4 :Text;
  # Backend-local instance identity.

  bootGeneration @5 :UInt64;
  # Guest boot attempt retained during adoption.

  process @6 :ProcessIdentity;
  # Optional Linux process ownership checked before signaling.

  ownedPaths @7 :List(Data);
  # Node-local files retained until cleanup completes.

  attachments @8 :List(Attachment);
  # Volume grants that remain owned by this instance.

  slotIds @9 :List(UInt64);
  # Scheduler capacity held by the workload.

  gpuDeviceIds @10 :List(Text);
  # Assigned devices retained for OCI cleanup.

  resources @11 :Workload.RuntimeReservation;
  # Application limits and charged host resources.

  overhead @12 :Topology.RuntimeOverhead;
  # Allowance used to verify the saved resource totals.

  reservedStorageBytes @13 :UInt64;
  # Physical byte reservation reconstructed before new admission.

  backendState @14 :Data;
  # Only the backend selected by backendKind interprets these recovery bytes.
  # Never contains plaintext launch configuration.
}

struct ProcessIdentity {
  pid @0 :UInt32;
  # Linux PID, checked together with its start time.

  startTimeTicks @1 :UInt64;
  # Prevents an old record from adopting a reused PID.

  hostBootId @2 :Data;
  # Prevents process adoption across host reboots even when PID and start time repeat.
}

struct Attachment {
  id @0 :Data;
  # Volume-layer grant identity.

  source :union {
    # Keep the original Linux path bytes so recovery can reopen the same
    # directory, file or device even when its name is not valid UTF-8.

    hostPath @1 :Data;
    # Host directory or staged OCI secret file.

    blockDevice @2 :Data;
    # Block device granted to a guest.
  }

  target @3 :Data;
  # Path exposed inside the workload.

  readOnly @4 :Bool;
  # Restricts the grant to reads when set.
}
