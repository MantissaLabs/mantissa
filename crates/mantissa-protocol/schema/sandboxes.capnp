@0xeac4a0b0116f358c;

using Workload = import "workload.capnp";
using Task = import "task.capnp";

interface Sandboxes {
  create @0 (request :CreateRequest) -> (result :SandboxResult);
  # Reserve a workspace and return its status once the worker confirms the
  # assignment. The sandbox may still be starting.

  list @1 (after :Data, limit :UInt16 = 100) -> (items :List(Sandbox), next :Data);
  # List the local view in UUID order, with up to 500 items per page.
  # Leave "after" empty for the first page. Use the UUID in "next" as the
  # next page's "after" value. An empty "next" marks the last page.

  inspect @2 (id :Data) -> (result :SandboxResult);
  # Ask the assigned worker for the current status of one sandbox.

  exec @3 (id :Data, command :List(Text), stdin :Bool, sink :Task.TaskLogSink,
           terminal :TerminalSize)
      -> (session :Task.TaskExecSession, failure :Failure);
  # Run the command in /tmp. The first argument names the executable.
  # Set stdin to send input through the session. The sink receives output.
  # Supply terminal with stdin enabled to combine output on a pseudo-terminal.
  # Omit it for separate stdout and stderr. A failure replaces the session.
  # If the reply is lost, the command may already have run.

  terminate @4 (id :Data) -> (result :SandboxResult);
  # Stop all commands and discard the sandbox's private files.
  # Return the stopping state while cleanup is pending.
}

struct TerminalSize {
  width @0 :UInt16;
  # Initial number of columns. Must be positive.

  height @1 :UInt16;
  # Initial number of rows. Must be positive.
}

struct CreateRequest {
  requestId @0 :Data;
  # Nonzero UUID chosen by the client, encoded as 16 bytes. If the reply is
  # lost, retry on the same daemon with this ID and the same options.

  image @1 :Text;
  # Image that supplies the filesystem and tools. Its entrypoint is ignored.

  executionPlatform @2 :Text;
  # Choose "oci" or "microvm". Both require sandboxed isolation.

  resources @3 :Resources;
  # Capacity to reserve on one worker for the lifetime of the sandbox.

  timeoutSecs @4 :UInt32 = 900;
  # Positive lifetime in seconds, including admission and startup.
}

struct Resources {
  cpuMillis @0 :UInt64;
  # CPU in milli-cores. A value of 1000 requests one core's worth of CPU time.

  memoryMb @1 :UInt64;
  # Memory in MiB, matching the workload manifest.

  gpu @2 :Workload.GpuRequest;
  # Optional requirements for exclusive GPUs held until the worker cleans
  # up the workspace. Each device must meet every requirement.
}

struct Sandbox {
  id @0 :Data;
  # Sandbox UUID as 16 bytes. The underlying workload has the same UUID.

  nodeId @1 :Data;
  # UUID of the worker that owns the workspace, encoded as 16 bytes.

  image @2 :Text;
  # Image reference used to create the workspace.

  executionPlatform @3 :Text;
  # Platform assigned to the sandbox, either "oci" or "microvm".

  resources @4 :Resources;
  # Capacity reserved for all commands sharing this workspace.

  expiresAt @5 :UInt64;
  # Deadline in Unix seconds. Retries and commands never extend it.

  state @6 :State;
  # Lifecycle state observed by the worker or the node serving a list request.

  reason @7 :Text;
  # Startup progress or failure details. Empty when no details are available.

  gpuDeviceIds @8 :List(Text);
  # Device IDs assigned by the worker's scheduler. These identify the
  # reservation on the host. Device numbers inside the sandbox can differ.
}

enum State {
  starting @0;
  # The worker is preparing the workspace and checking the sandbox policy.

  ready @1;
  # The worker can accept commands in the workspace.

  stopping @2;
  # The worker rejects new commands while it reclaims the workspace.

  failed @3;
  # Startup failed or the sandbox helper exited unexpectedly.
}

struct SandboxResult {
  union {
    sandbox @0 :Sandbox;
    # Current worker status, including pending startup or cleanup.

    failure @1 :Failure;
    # Reason the operation could not be completed or confirmed.

    removed @2 :Void;
    # The worker already removed the sandbox. No further cleanup is needed.
  }

  replayed @3 :Bool;
  # True when create recognized a previous submission with the same request ID.
}

struct Failure {
  code @0 :Code;
  # Stable error category for clients deciding how to handle the failure.

  message @1 :Text;
  # Human-readable details for the caller.

  enum Code {
    invalidRequest @0;
    # The request contains invalid or unsupported options.

    requestConflict @1;
    # The daemon recorded different options for this request ID.

    noCapacity @2;
    # The scheduler could not reserve the requested resources on a worker.

    admissionUnknown @3;
    # The daemon could not confirm the assignment. Retry create on the same
    # daemon with the original request ID.

    notFound @4;
    # No standalone sandbox is known for this UUID.

    notReady @5;
    # The worker cannot accept a command for this sandbox in its current state.

    gone @6;
    # The worker or submitting daemon has a record of the sandbox's removal.

    workerUnavailable @7;
    # The worker could not confirm the operation. An exec may already have run.

    internal @8;
    # A daemon error prevented the operation from completing.
  }
}
