@0xb69f5cf433c9f6d5;

using Workload = import "workload.capnp";

interface Agents {
  submit @0 (session :AgentSessionSpec, runId :Data) -> (sessionId :Data, runId :Data);
  # Create a session. If pendingInput is set, supply a distinct runId for
  # the first run. Otherwise leave runId empty. Retry with the same IDs.

  listSessions @1 () -> (sessions :List(AgentSessionSpec));
  # List all first-class agent sessions with their current replicated state.

  listRuns @2 (sessionId :Data) -> (runs :List(AgentRunSpec));
  # List all durable runs, optionally filtered by one owning session UUID.

  submitInput @3 (sessionId :Data, input :Text, runId :Data, expectedVersion :UInt64) -> (runId :Data);
  # Pass the idle session's phaseVersion as expectedVersion. Reuse runId and
  # input on retry so the controller can recognize an already accepted run.

  inspect @4 (sessionId :Data, inspection :AgentInspection, runId :Data) -> (session :AgentSessionSpec, runs :List(AgentRunSpec));
  # Read the session and select how much run history to return with it.

  cancel @5 (sessionId :Data, expectedRunId :Data) -> (session :AgentSessionSpec);
  # Cancel only if expectedRunId is still active. A delayed request must
  # never cancel the next run.

  close @6 (sessionId :Data, expectedRunId :Data) -> (session :AgentSessionSpec);
  # Stop accepting input and cancel the observed active run. Leave expectedRunId
  # empty to close only if the session is still idle.

  delete @7 (sessionId :Data) -> (session :AgentSessionSpec);
  # Delete one previously closed durable agent session and its retained run history.

  snapshot @8 (sessionId :Data, savedRunId :Data, name :Text)
      -> (reference :Text, savedRunId :Data, copies :UInt16);
  # Publish the verified disk from savedRunId on the bound node. An empty
  # name selects snapshots/agents:<run UUID>. Retry with the same arguments
  # to recover the immutable cluster reference and confirmed copy count.
}

# Select which run records accompany the session in an inspect reply.
enum AgentInspection {
  history @0;
  # Return all known runs for an explicit inspection.

  current @1;
  # Return the session without run records. Clients read phaseVersion or
  # activeRunId here before requesting a change.

  wait @2;
  # Return the requested run. If runId is empty, prefer the active run,
  # then the last run. Query the bound node when the session keeps its disk.
}

# Controls the private filesystem across runs. Each run starts a new process.
enum FilesystemLifetime {
  run @0;
  # Start each run from the session image and discard its private changes.

  session @1;
  # Keep the last successful run's verified disk on the bound node.
  # Failed and cancelled runs leave the previous save intact.
}

struct AgentSessionSpec {
  id @0 :Data;
  # Session UUID as 16-byte binary data. The client chooses it before submission.

  name @1 :Text;
  # Human-facing session name.

  image @2 :Text;
  # Runtime image reference for runs launched from this session.

  command @3 :List(Text);
  # Entrypoint command and arguments.

  tty @4 :Bool;
  # Allocate a terminal for the run entrypoint.

  cpuMillis @5 :UInt64;
  # Requested CPU in milli-cores.

  memoryBytes @6 :UInt64;
  # Requested memory in bytes.

  gpu @7 :Workload.GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  restartPolicy @8 :Workload.RestartPolicy;
  # Shared execution restart policy. Current controller rejects non-empty values.

  env @9 :List(Workload.EnvironmentVar);
  # Environment variables shared with run execution.

  secretFiles @10 :List(Workload.SecretFile);
  # Secret-backed file projections.

  volumes @11 :List(Workload.VolumeMount);
  # Named volumes mounted into runs launched from this session.

  networks @12 :List(Data);
  # Overlay network UUIDs as 16-byte binary data.

  executionPlatform @13 :Text = "oci";
  # Execution platform requested for runs launched from this session. Defaults to oci.

  isolationMode @14 :Text = "sandboxed";
  # Isolation contract requested for runs launched from this session. Defaults to sandboxed.

  isolationProfile @15 :Text;
  # Optional named isolation profile. Empty means the node-default profile for that mode.

  createdAt @16 :Text;
  # First creation timestamp for the durable session.

  updatedAt @17 :Text;
  # Last replicated update timestamp.

  phaseVersion @18 :UInt64;
  # Advances on every session change, including cleanup without a new event.
  # A new input must match the version the caller observed while idle.

  status @19 :AgentSessionStatus;
  # Current coarse lifecycle status.

  statusDetail @20 :Text;
  # Optional human-facing detail for the current status.

  activeRunId @21 :Data;
  # UUID of the accepted run until it finishes, including time spent saving.
  # Empty when the session has no active run.

  lastRunId @22 :Data;
  # Most recently accepted run, even if it failed or was cancelled.
  # Use savedRunId to find the disk for the next run.

  pendingInput @23 :Text;
  # Optional first input on submit. Acceptance moves it to the run's prompt.

  workspace @24 :AgentWorkspacePolicy;
  # Durable workspace policy owned by the session.

  tools @25 :AgentToolPolicy;
  # Durable tool policy owned by the session.

  checkpoint @26 :AgentCheckpointPolicy;
  # Durable checkpointing policy owned by the session.

  interaction @27 :AgentInteractionPolicy;
  # Durable human-in-the-loop policy owned by the session.

  events @28 :List(AgentEventEntry);
  # Recent structured event history retained on the session record.

  terminationGracePeriodSecs @29 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @30 :List(Text);
  # Optional command executed inside the run before termination begins.

  liveness @31 :Workload.LivenessProbe;
  # Optional local liveness probe evaluated by the hosting runtime.

  requiredNetworks @32 :List(Workload.NetworkRequirement);
  # Networks referenced by the manifest that the agent controller must provision before placement.

  admissionPolicy @33 :Workload.AdmissionPolicy;
  # Workload admission contract selected for runs launched from this session.

  placement @34 :Workload.PlacementPolicy;
  # Generic workload placement policy for runs launched from this session.

  deploymentPolicy @35 :Workload.DeploymentPolicy;
  # Controller-owned deadline policy for runs launched from this session.

  registryAuth @36 :Workload.SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  executionMetadata @37 :Workload.ExecutionMetadata;
  # Saved image choices and sandbox restrictions inherited by controller attempts.

  filesystemLifetime @38 :FilesystemLifetime;
  # Chosen at submission and fixed for all runs in this session.

  boundNodeId @39 :Data;
  # When filesystemLifetime is session, the accepting node records its UUID
  # before the first run. Only that node can update the session or run its
  # workloads. Empty when filesystemLifetime is run.

  savedRunId @40 :Data;
  # UUID of the run whose verified disk the next input will use.
  # Empty until the first successful save and cleared on close.

  eventSequence @41 :UInt64;
  # Last sequence number issued. Keep counting when old events leave the list.

  submissionDigest @42 :Data;
  # BLAKE3 digest of the canonical submit request. The controller checks
  # retries against it even after the first input leaves the event history.

  discardRunIds @43 :List(Data);
  # Runs whose private disks need cleanup. Keep each UUID until removal
  # succeeds so the controller can retry after a restart.

  deleteRequested @44 :Bool;
  # Set before deleting run history. If deletion stops partway through,
  # the controller removes the remaining runs before deleting the session.
}

struct AgentRunSpec {
  id @0 :Data;
  # Run UUID as 16-byte binary data.

  sessionId @1 :Data;
  # Owning agent session identifier.

  sessionName @2 :Text;
  # Human-facing session name copied onto the run for operator diagnostics.

  image @3 :Text;
  # Runtime image reference for this concrete run.

  command @4 :List(Text);
  # Entrypoint command and arguments for this run.

  tty @5 :Bool;
  # Allocate a terminal for the run entrypoint.

  cpuMillis @6 :UInt64;
  # Requested CPU in milli-cores.

  memoryBytes @7 :UInt64;
  # Requested memory in bytes.

  gpu @8 :Workload.GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  restartPolicy @9 :Workload.RestartPolicy;
  # Shared execution restart policy. Current controller rejects non-empty values.

  env @10 :List(Workload.EnvironmentVar);
  # Environment variables shared with run execution.

  secretFiles @11 :List(Workload.SecretFile);
  # Secret-backed file projections.

  volumes @12 :List(Workload.VolumeMount);
  # Named volumes mounted into this run.

  networks @13 :List(Data);
  # Overlay network UUIDs as 16-byte binary data.

  executionPlatform @14 :Text = "oci";
  # Execution platform requested for this run. Defaults to oci.

  isolationMode @15 :Text = "sandboxed";
  # Isolation contract requested for this run. Defaults to sandboxed.

  isolationProfile @16 :Text;
  # Optional named isolation profile. Empty means the node-default profile for that mode.

  createdAt @17 :Text;
  # Run creation timestamp.

  updatedAt @18 :Text;
  # Last replicated update timestamp.

  phaseVersion @19 :UInt64;
  # Monotonic causal version for lifecycle mutations.

  status @20 :AgentRunStatus;
  # Current coarse lifecycle status.

  statusDetail @21 :Text;
  # Optional human-facing detail for the current status.

  workloadId @22 :Data;
  # The controller reuses the run UUID for the workload. This field stays
  # empty until the controller records the admitted launch.

  prompt @23 :Text;
  # Structured user input that triggered this run, empty when none was queued.

  exitCode @24 :Int32;
  # Last observed run exit code. Value is meaningful only when hasExitCode is true.

  hasExitCode @25 :Bool;
  # Distinguishes unset exit codes from an actual zero exit status.

  startedAt @26 :Text;
  # Timestamp recorded when the run first entered running state.

  finishedAt @27 :Text;
  # Timestamp recorded when the run reached a terminal state.

  terminationGracePeriodSecs @28 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @29 :List(Text);
  # Optional command executed inside the run before termination begins.

  liveness @30 :Workload.LivenessProbe;
  # Optional local liveness probe evaluated by the hosting runtime.

  admissionPolicy @31 :Workload.AdmissionPolicy;
  # Workload admission contract selected for this run.

  placement @32 :Workload.PlacementPolicy;
  # Generic workload placement policy for this run.

  deploymentPolicy @33 :Workload.DeploymentPolicy;
  # Controller-owned deadline policy for this run.

  registryAuth @34 :Workload.SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  executionMetadata @35 :Workload.ExecutionMetadata;
  # Saved image choices and sandbox restrictions inherited by controller attempts.

  boundNodeId @36 :Data;
  # Copied from the session when input is accepted. A nonempty UUID restricts
  # placement to that node, even on the first run before a saved disk exists.

  restoreRunId @37 :Data;
  # The session's savedRunId at acceptance. Copy that run's disk for this
  # launch or start from the session image when empty.

  cancelRequested @38 :Bool;
  # Cancel and close set this before stopping the workload. If disk
  # verification is already in progress, the controller discards its result.

  taskEpoch @39 :UInt64;
  # Assignment generation recorded at admission. A different generation
  # of the same workload cannot supply this run's disk.

  launchAttempt @40 :UInt64;
  # Identifies the launch within taskEpoch. Saving and cleanup must act
  # only on the private disk created by that attempt.
}

struct AgentWorkspacePolicy {
  mount @0 :Workload.VolumeMount;
  # Optional workspace mount. Empty volumeId means "unset".

  workingDirectory @1 :Text;
  # Preferred working directory inside the run, empty when unset.

  persistent @2 :Bool;
  # Whether the workspace should persist across runs.
}

struct AgentToolPolicy {
  allowedTools @0 :List(Text);
  # Explicitly allowed tool identifiers.

  allowNetwork @1 :Bool;
  # Whether outbound network access is allowed inside runs from this session.

  allowPty @2 :Bool;
  # Whether pseudo-terminal allocation is allowed for tools inside runs from this session.

  allowWrite @3 :Bool;
  # Whether tool-driven filesystem writes are allowed.
}

struct AgentCheckpointPolicy {
  enabled @0 :Bool;
  # Whether checkpointing is enabled for the session.

  intervalSecs @1 :UInt32;
  # Checkpoint interval in seconds, 0 means unset.

  mount @2 :Workload.VolumeMount;
  # Optional checkpoint mount. Empty volumeId means "unset".
}

struct AgentInteractionPolicy {
  requireUserInputBetweenRuns @0 :Bool;
  # Whether the controller should wait for explicit user input before launching another run.

  maxTurnsPerRun @1 :UInt16;
  # Upper bound for autonomous turns inside one run before execution should yield.

  idleTimeoutSecs @2 :UInt32;
  # Optional idle timeout in seconds, 0 means unset.
}

struct AgentEventEntry {
  sequence @0 :UInt64;
  # Session-local monotonic event sequence.

  createdAt @1 :Text;
  # Event creation timestamp.

  kind @2 :AgentEventKind;
  # Structured event kind.

  runId @3 :Data;
  # Associated run identifier, empty when the event is session-scoped.

  message @4 :Text;
  # Optional human-readable event detail.

  toolName @5 :Text;
  # Optional tool identifier for tool-related events.
}

# The session decides whether the next input can start a run.
enum AgentSessionStatus {
  waitingInput @0;
  # The session can accept input. No workload is reserved while it waits.

  queued @1;
  # The controller accepted an input and has yet to observe the run start.

  running @2;
  # The controller observed the workload start. Check the run status to
  # see whether it is still executing or saving its disk.

  failed @3;
  # The last run failed. A new input can still use the previous save.

  closing @4;
  # The session rejects new input while the controller stops the active run.

  closed @5;
  # No further runs can start. Disk cleanup may still delay deletion.
}

# A run stays active through disk verification, even after the workload exits.
enum AgentRunStatus {
  pending @0;
  # The run has an ID and a prompt, even if placement has yet to finish.

  running @1;
  # The controller observed the workload running or paused.

  succeeded @2;
  # The workload exited successfully and any required disk save completed.

  failed @3;
  # Launch, execution or disk verification failed. Check statusDetail even
  # when exitCode is zero.

  cancelled @4;
  # The controller finished cancelling the run without replacing the saved disk.

  saving @5;
  # The VM has exited and its slots are free. The image service must
  # verify the disk before the controller can report success.
}

# Entries in the session's recent history. A run can produce several entries.
enum AgentEventKind {
  userInput @0;
  # The session received input. The message holds the prompt.

  needInput @1;
  # The next run requires another explicit input.

  runQueued @2;
  # The controller accepted the input under the caller's runId.

  runStarted @3;
  # The controller first observed the run's workload executing.

  runCompleted @4;
  # The run succeeded and the session can accept more input.

  runFailed @5;
  # The run failed. The message records the reason when available.

  toolCall @6;
  # The agent requested the tool named by toolName.

  toolResult @7;
  # The named tool returned a result to the agent.

  checkpointSaved @8;
  # The controller selected this run's verified disk for the next input.

  sessionOpened @9;
  # The first event in a new session, before any initial input.

  sessionClosed @10;
  # The session stopped accepting input and released its claim on the saved disk.

  runCancelled @11;
  # Cancellation finished. The session either waits for input or closes.
}

# Gossip tells peers where to request MST sync. Only sync transfers records
# and their causal clocks, so a delayed message cannot overwrite a newer run.
struct AgentEvent {
  changed @0 :Data;
  # UUID of the node that committed the update in the enclosing gossip view.
}

# Sessions and runs share the Agents tree. Each UUID identifies one record.
struct AgentRecord {
  union {
    session @0 :AgentSessionSpec;
    # Session state and recent events stored under the session UUID.

    run @1 :AgentRunSpec;
    # One accepted input and its execution state stored under the run UUID.
  }
}
