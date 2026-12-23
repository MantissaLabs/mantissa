@0xc040d5aebc3fbc7e;

using Workload = import "workload.capnp";

interface Task {
  start @0 (request :TaskStartRequest) -> (spec :TaskSpec);
  # Start a new standalone task and return its durable task projection.

  list @1 (request :TaskListRequest) -> (tasks :List(TaskSpec));
  # List tasks matching the provided state filters.

  stop @2 (request :TaskStopRequest) -> (spec :TaskSpec);
  # Stop a task and return its final spec.

  startMany @3 (requests :List(TaskStartRequest)) -> (specs :List(TaskSpec));
  # Start multiple standalone tasks in one batch.

  logs @4 (request :TaskLogsRequest);
  # Stream one task's runtime logs into the caller-provided sink.

  attach @5 (request :TaskAttachRequest) -> (session :TaskAttachSession);
  # Attach to one task's live stdio stream and return a session for stdin forwarding.

  exec @6 (request :TaskExecRequest) -> (session :TaskExecSession);
  # Start one command inside a running task and return a session for stdin forwarding/results.

  inspect @7 (selector :Text) -> (result :TaskInspectResult);
  # Inspect one task by UUID, exact name, or unique UUID prefix, including stopped tasks.
}

struct TaskInspectResult {
  # Selection failures remain distinct from transport or storage failures.
  union {
    spec @0 :TaskSpec;
    # The selector resolves to one task: returns its configuration and lifecycle state.

    notFound @1 :Void;
    # No task matches the selector in this node's replicated state.

    ambiguous @2 :Void;
    # The exact name or UUID prefix matches multiple tasks: advise using a full UUID.
  }
}

interface TaskLogSink {
  pushFrame @0 (frame :TaskLogFrame) -> stream;
  # Push one ordered log frame while preserving backpressure end to end.

  end @1 ();
  # Indicates that the requested log stream has finished.
}

struct TaskLogsRequest {
  selector @0 :Text;
  # Task UUID or unique prefix.

  options @1 :TaskLogsOptions;
  # Stream options mirroring runtime log-follow semantics.

  sink @2 :TaskLogSink;
  # Sink receiving streamed log frames.
}

struct TaskLogsOptions {
  follow @0 :Bool;
  # Keep the stream open and continue following future log output.

  stdout @1 :Bool;
  # Include stdout frames in the stream.

  stderr @2 :Bool;
  # Include stderr frames in the stream.

  timestamps @3 :Bool;
  # Ask the runtime to prefix each log line with its timestamp when supported.

  tail @4 :Text;
  # Number of trailing lines to return, or "all".
}

interface TaskInput {
  pushInput @0 (data :Data) -> stream;
  # Stream one chunk of stdin. The sender can queue more chunks while
  # the runtime is reading, subject to Cap'n Proto flow control.

  closeInput @1 ();
  # Deliver EOF after the last write without ending the output stream.

  resize @2 (width :UInt16, height :UInt16);
  # Resize an exec terminal in order with stdin. Width is the number of
  # columns and height is the number of rows. Both must be positive.
}

interface TaskAttachSession {
  getInput @0 () -> (input :TaskInput);
  # Return the attachment's input stream. Keep the session until detach
  # or the end of output, even after closing stdin.
}

struct TaskAttachRequest {
  selector @0 :Text;
  # Task UUID or unique prefix.

  options @1 :TaskAttachOptions;
  # Stream options mirroring runtime attach semantics.

  sink @2 :TaskLogSink;
  # Sink receiving streamed stdout/stderr/console frames.
}

struct TaskAttachOptions {
  logs @0 :Bool;
  # Replay previous buffered output before streaming live frames.

  stream @1 :Bool;
  # Keep streaming future stdout/stderr/console output.

  stdin @2 :Bool;
  # Attach the caller's stdin to the runtime instance input stream.

  stdout @3 :Bool;
  # Include stdout frames in the stream.

  stderr @4 :Bool;
  # Include stderr frames in the stream.

  detachKeys @5 :Text;
  # Optional detach key override in the runtime's detach-key format.

  ttyWidth @6 :UInt16;
  # Initial terminal width in columns for TTY attach sessions, 0 = unspecified.

  ttyHeight @7 :UInt16;
  # Initial terminal height in rows for TTY attach sessions, 0 = unspecified.
}

interface TaskExecSession {
  getInput @0 () -> (input :TaskInput);
  # Return the command's input stream. Releasing the session cancels the
  # runtime stream even when the command has stopped reading stdin.

  waitResult @1 () -> (hasExitCode :Bool, exitCode :Int32);
  # Wait for the command to finish and return its exit status when available.
}

struct TaskExecRequest {
  selector @0 :Text;
  # Task UUID or unique prefix.

  options @1 :TaskExecOptions;
  # Stream options mirroring interactive runtime exec semantics.

  sink @2 :TaskLogSink;
  # Sink receiving streamed stdout/stderr/console frames.
}

struct TaskExecOptions {
  command @0 :List(Text);
  # Command/argv to start inside the running task runtime instance.

  stdin @1 :Bool;
  # Attach the caller's stdin to the exec input stream.

  stdout @2 :Bool;
  # Include stdout frames in the stream.

  stderr @3 :Bool;
  # Include stderr frames in the stream.

  tty @4 :Bool;
  # Allocate a pseudo-terminal for the exec session.

  detachKeys @5 :Text;
  # Optional detach key override in the runtime's exec format.

  ttyWidth @6 :UInt16;
  # Initial terminal width in columns for TTY exec sessions, 0 = unspecified.

  ttyHeight @7 :UInt16;
  # Initial terminal height in rows for TTY exec sessions, 0 = unspecified.
}

enum TaskLogStream {
  # A pseudo-terminal combines both output streams before the runtime sends frames.

  stdout @0;
  # Forward these bytes to the caller's standard output.

  stderr @1;
  # Keep diagnostics separate from the command's standard output.

  console @2;
  # Display the combined terminal output, including any terminal control sequences.
}

struct TaskLogFrame {
  stream @0 :TaskLogStream;
  # Logical output stream for this frame.

  data @1 :Data;
  # Raw bytes emitted by the runtime.
}

#
# `TaskSpec` is the task-shaped projection returned by the public task RPC.
# It contains only the execution-facing fields shared by runnable workloads.
# Shared ownership metadata stays in the internal workload schema and is not
# exposed through this task-oriented interface.
struct TaskSpec {
  id @0 :Data;
  # Task UUID v4 as 16 bytes.

  name @1 :Text;
  # Human-readable task name.

  image @2 :Text;
  # Execution image/binary identifier from the workload execution spec.

  state @3 :Text;
  # Current runtime state label.

  createdAt @4 :Text;
  # RFC3339 timestamp when the task was created.

  command @5 :List(Text);
  # Command/argv for the task entrypoint.

  nodeId @6 :Data;
  # 16-byte UUID of the node hosting the task.

  nodeName @7 :Text;
  # Human-readable name of the hosting node.

  slotIds @8 :List(UInt64);
  # Scheduler slot identifiers reserved for the task.

  cpuMillis @9 :UInt64;
  # Allocated CPU in milli-cores.

  memoryBytes @10 :UInt64;
  # Allocated memory in bytes.

  restartPolicy @11 :Workload.RestartPolicy;
  # Restart behavior for the task.

  env @12 :List(Workload.EnvironmentVar);
  # Environment variables injected into the task.

  secretFiles @13 :List(Workload.SecretFile);
  # Secret-backed files mounted into the task.

  networks @14 :List(Data);
  # Required network UUIDs (16 bytes each).

  updatedAt @15 :Text;
  # RFC3339 timestamp when the task was last updated.

  gpu @16 :Workload.GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  gpuDeviceIds @17 :List(Text);
  # Allocated GPU device identifiers (UUIDs preferred).

  phaseReason @18 :Text;
  # Optional current lifecycle phase reason (for example image pull retry/backoff details).

  phaseProgress @19 :Text;
  # Optional current lifecycle phase progress marker.

  taskEpoch @20 :UInt64;
  # Assignment generation for this task identity. Increments when ownership/placement changes.

  phaseVersion @21 :UInt64;
  # Monotonic lifecycle version incremented on each task state transition.

  launchAttempt @22 :UInt64;
  # Monotonic launch attempt for this task incarnation.

  lastTerminalObservedLaunch @23 :UInt64;
  # Last launch attempt observed as terminal, 0 means unset.

  terminationGracePeriodSecs @24 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @25 :List(Text);
  # Optional command executed inside the runtime instance before termination begins.

  volumes @26 :List(Workload.VolumeMount);
  # Named volumes mounted into the task runtime.

  liveness @27 :Workload.LivenessProbe;
  # Optional local liveness probe executed by the hosting runtime.

  tty @28 :Bool;
  # Whether the task runtime was created with an allocated terminal.

  leaseId @29 :Data;
  # 16-byte UUID of the prepared scheduler lease, empty when the task is already committed.

  leaseCoordinatorNodeId @30 :Data;
  # 16-byte UUID of the node that coordinated the prepared lease, empty when unset.

  executionPlatform @31 :Text = "oci";
  # Execution platform used to host this task. Defaults to oci.

  isolationMode @32 :Text = "standard";
  # Isolation contract used to host this task. Defaults to standard.

  isolationProfile @33 :Text;
  # Optional named isolation profile used when the task requests sandboxed execution.

  ports @34 :List(Workload.PortBinding);
  # Node-local host port bindings requested by the task.

  registryAuth @35 :Workload.SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  executionMetadata @36 :Workload.ExecutionMetadata;
  # Immutable execution choices and assignment metadata retained across retries.
}

struct TaskStartRequest {
  # Standalone task launch request exposed by the task RPC.

  name @0 :Text;
  # Human-readable task name for the resulting standalone task.

  image @1 :Text;
  # Execution image or binary identifier.

  command @2 :List(Text);
  # Command/argv for the task entrypoint.

  cpuMillis @3 :UInt64;
  # Requested CPU in milli-cores.

  memoryBytes @4 :UInt64;
  # Requested memory in bytes.

  slotIds @5 :List(UInt64);
  # Scheduler slot identifiers to bind.

  taskId @6 :Data;
  # Desired task UUID (16 bytes) for the resulting standalone task.

  restartPolicy @7 :Workload.RestartPolicy;
  # Restart behavior for the task.

  env @8 :List(Workload.EnvironmentVar);
  # Environment variables injected into the task.

  secretFiles @9 :List(Workload.SecretFile);
  # Secret-backed files mounted into the task.

  networks @10 :List(Data);
  # Required networks as 16-byte UUIDs.

  gpu @11 :Workload.GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  gpuDeviceIds @12 :List(Text);
  # Requested GPU device identifiers (UUIDs preferred).

  terminationGracePeriodSecs @13 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @14 :List(Text);
  # Optional command executed inside the runtime instance before termination begins.

  volumes @15 :List(Workload.VolumeMount);
  # Named volumes mounted into the task runtime.

  liveness @16 :Workload.LivenessProbe;
  # Optional local liveness probe executed by the hosting runtime.

  executionPlatform @17 :Text = "oci";
  # Execution platform requested for this task.

  isolationMode @18 :Text = "standard";
  # Isolation contract requested for this task.

  isolationProfile @19 :Text;
  # Optional named isolation profile requested for sandboxed task execution.

  registryAuth @20 :Workload.SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  sandboxPolicy @21 :Workload.SandboxPolicy;
  # Filesystem grants and network permissions requested for sandboxed isolation.
}

struct TaskStopRequest {
  selector @0 :Text;
  # Task UUID or unique prefix.
}

struct TaskListRequest {
  states @0 :List(TaskStateFilter);
  # State filters to apply to the task listing.
}

enum TaskStateFilter {
  pending @0;
  # Task is pending scheduling.

  creating @1;
  # Task is being created.

  volumeUnavailable @2;
  # Task is blocked on one or more node-local volumes.

  running @3;
  # Task is running.

  stopping @4;
  # Task is stopping.

  paused @5;
  # Task is paused.

  stopped @6;
  # Task is stopped.

  failed @7;
  # Task failed.

  exited @8;
  # Task exited normally.

  unknown @9;
  # Unknown task state.
}
