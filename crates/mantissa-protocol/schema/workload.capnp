@0xbe8f6b7fd1e7ca42;

using TopologySchema = import "topology.capnp";
using VolumeSchema = import "volumes.capnp";
using import "network.capnp".NetworkDriver;
using import "network.capnp".NetworkRealizationSelection;

struct GpuRequest {
  count @0 :UInt32;
  # Number of exclusive devices. Zero means no GPU.

  model @1 :Text;
  # NVIDIA model required on every device. Empty accepts any model.

  minMemoryBytes @2 :UInt64;
  # Minimum total memory on each device. Zero leaves memory unrestricted.

  minComputeCapability @3 :Text;
  # Minimum CUDA major.minor version. Empty leaves compute capability unrestricted.
}

interface Workload {
  stop @0 (request :WorkloadStopRequest) -> (spec :WorkloadSpec);
  # Stop one workload instance identified by its durable UUID.

  list @1 (request :WorkloadListRequest) -> (workloads :List(WorkloadSpec));
  # List workload rows matching the provided lifecycle filters.

  applyAssignments @2 (request :WorkloadAssignmentBatchRequest)
      -> (response :WorkloadAssignmentBatchResponse);
  # Apply one owner-built assignment batch to the target node.

  coordinateServiceShard @3 (request :ServiceShardAssignmentRequest)
      -> (response :ServiceShardAssignmentResponse);
  # Coordinate one deterministic service deployment shard on behalf of its owner.

  getStatus @4 (request :WorkloadStatusRequest)
      -> (result :WorkloadStatusResult);
  # Read one workload's exact local status or report that this node does not own it.
}

struct SecretRef {
  name @0 :Text;
  # Logical secret name.

  versionId @1 :Data;
  # 16-byte UUID for a specific version, empty = latest.
}

struct EnvironmentVar {
  name @0 :Text;
  # Environment variable name.

  value @1 :Text;
  # Optional literal value (empty when using secret).

  secret @2 :SecretRef;
  # Optional secret reference (used instead of literal value).
}

struct SecretFile {
  path @0 :Text;
  # Runtime filesystem path for the secret file.

  secret @1 :SecretRef;
  # Secret reference to materialize.

  mode @2 :UInt32;
  # POSIX file mode, 0 = policy default (0o400, or 0o440 for fsGroup).

  ownership @3 :VolumeSchema.FilesystemOwnership;
  # Ownership policy applied to the staged secret file on the target node.

  pathEnvName @4 :Text;
  # Optional plain environment variable set to the mounted runtime path.
}

struct VolumeMount {
  volumeId @0 :Data;
  # Referenced volume UUID as 16 bytes.

  volumeName @1 :Text;
  # Logical volume name for operator-facing diagnostics.

  target @2 :Text;
  # Runtime filesystem path where the volume should be mounted.

  readOnly @3 :Bool;
  # Mount the volume read-only inside the runtime instance.
}

struct NetworkRequirement {
  name @0 :Text;
  # Human-readable network name referenced by a workload manifest.

  driver @1 :NetworkDriver;
  # Requested network driver.

  ipFamily @2 :NetworkRequirementIpFamily;
  # Optional family override for deterministic auto-created subnets.

  realization @3 :NetworkRealizationSelection;
  # Optional local dataplane realization policy for auto-created networks.
}

enum NetworkRequirementIpFamily {
  default @0;
  # Use the daemon's configured default network family.

  ipv4 @1;
  # Create the network in the default IPv4 range.

  ipv6 @2;
  # Create the network in the default IPv6 ULA range.
}

enum PortProtocol {
  tcp @0;
  # TCP host binding.

  udp @1;
  # UDP host binding.
}

struct PortBinding {
  name @0 :Text;
  # Human-readable port label scoped to the workload template.

  targetPort @1 :UInt16;
  # Port inside the runtime instance.

  hostPort @2 :UInt16;
  # Static node-local host port bound on the node running the workload.

  hostIp @3 :Text;
  # Host IP to bind, usually 0.0.0.0 or 127.0.0.1.

  protocol @4 :PortProtocol;
  # Transport protocol for this binding.
}

struct ServiceMetadata {
  serviceName @0 :Text;
  # Name of the service that owns this workload replica.

  templateName @1 :Text;
  # Task template name within the owning service.

  serviceEpoch @2 :UInt64;
  # Service generation that produced this workload replica.

  replica @3 :UInt16;
  # One-based replica number within the task template.

  handoff @4 :ServiceReplicaHandoff;
  # Start-first handoff that created this workload, when applicable.
}

struct ServiceReplicaHandoff {
  previousTaskId @0 :Data;
  # UUID of the task that occupied this replica slot when the handoff began.
}

struct JobMetadata {
  jobId @0 :Data;
  # UUID of the job controller that owns this workload attempt.

  jobName @1 :Text;
  # Human-readable job name.
}

struct AgentRunMetadata {
  sessionId @0 :Data;
  # UUID of the owning agent session.

  sessionName @1 :Text;
  # Human-readable agent session name.

  runId @2 :Data;
  # UUID of the owning agent run record.

  boundNodeId @3 :Data;
  # Copied from the agent run. Only this node can launch the workload
  # when the session keeps its private disk. Empty for the run lifetime.

  restoreRunId @4 :Data;
  # Run UUID of the saved disk to copy, or empty to start from the image.
  # The bound node checks this against the session before launch so a
  # delayed workload cannot restore a superseded disk.
}

struct WorkloadOwner {
  union {
    none @0 :Void;
    # Standalone workload with no higher-level controller owner.

    serviceReplica @1 :ServiceMetadata;
    # Service-owned workload replica.

    jobAttempt @2 :JobMetadata;
    # Job-owned workload attempt.

    agentRun @3 :AgentRunMetadata;
    # Agent-owned workload launched for one durable run.

    sandboxExpiresAt @4 :UInt64;
    # Standalone sandbox deadline in Unix seconds. The worker rejects new
    # commands and starts cleanup at expiry.
  }
}

enum AdmissionMode {
  incremental @0;
  # Batch-aware placement without a strict admission barrier.

  gang @1;
  # All-or-nothing admission for a controller-derived workload group.
}

struct AdmissionPolicy {
  mode @0 :AdmissionMode;
  # Generic workload admission contract selected by the owning controller.
}

struct DeploymentPolicy {
  progressDeadlineSecs @0 :UInt32;
  # Maximum seconds a controller may wait without observing deployment progress.

  healthyDeadlineSecs @1 :UInt32;
  # Maximum seconds one admitted workload has to become deployment-healthy.

  minHealthySecs @2 :UInt32;
  # Stability window after a workload becomes healthy before it unblocks deployment.
}

struct PlacementPolicy {
  constraints @0 :List(PlacementConstraint);
  # Hard scheduler constraints evaluated as typed selector/operator/value predicates.

  strategy @1 :PlacementStrategy;
  # Candidate ranking strategy used after hard constraints pass.
}

struct PlacementConstraint {
  selector @0 :PlacementConstraintSelector;
  # Typed selector evaluated against the candidate node.

  operator @1 :PlacementConstraintOperator;
  # Comparison applied between the selector value and the expected operand.

  value @2 :Text;
  # Expected operand compared against the selector value.
}

struct PlacementConstraintSelector {
  union {
    nodeId @0 :Void;
    # Match the candidate node UUID.

    nodeHostname @1 :Void;
    # Match the candidate node hostname.

    nodeIp @2 :Void;
    # Match the candidate node IP address or one CIDR operand.

    nodeAddress @3 :Void;
    # Match the advertised node address exactly.

    nodePlatformOs @4 :Void;
    # Match the scheduler-visible operating-system identifier.

    nodePlatformArch @5 :Void;
    # Match the scheduler-visible architecture identifier.

    nodeLabel @6 :Text;
    # Match one node label by key.
  }
}

enum PlacementConstraintOperator {
  eq @0;
  # Require the selector value to equal the expected operand.

  ne @1;
  # Require the selector value to differ from the expected operand.
}

enum PlacementStrategy {
  spread @0;
  # Prefer even workload distribution across matching nodes.

  binpack @1;
  # Prefer reusing the fullest matching node before expanding onto more peers.
}

enum AdmissionState {
  none @0;
  # Workload row is not waiting on a grouped admission barrier.

  pendingGroup @1;
  # Workload row is visible but must not be adopted by a runtime yet.

  groupCommitted @2;
  # Group resources are committed and the workload row may be adopted.
}

enum AdmissionGroupPhase {
  preparing @0;
  # Group preparation is in-flight and workloads must not be adopted.

  commitDecided @1;
  # Group resources committed and all member rows may be adopted.

  completed @2;
  # Group commit publication completed successfully.

  abortDecided @3;
  # Group must be stopped, removed, and released on every target node.
}

struct AdmissionGroupRecord {
  id @0 :Data;
  # Admission attempt UUID as 16 bytes.

  scopeId @1 :Data;
  # Controller-derived stable scope UUID for diagnostics and retries.

  coordinatorNodeId @2 :Data;
  # Node that prepared the distributed scheduler leases.

  targetNodeIds @3 :List(Data);
  # Nodes that may hold local resources or workload rows for this attempt.

  workloadIds @4 :List(Data);
  # Workload rows covered by this all-or-nothing admission decision.

  workloadCount @5 :UInt64;
  # Expected group cardinality.

  leaseExpiresAtUnixMs @6 :UInt64;
  # Latest safe time to commit a preparing group.

  phase @7 :AdmissionGroupPhase;
  # Durable admission decision phase.

  reason @8 :Text;
  # Operator-facing reason for abort decisions.

  createdAt @9 :Text;
  # RFC3339 timestamp when this attempt was first recorded.

  updatedAt @10 :Text;
  # RFC3339 timestamp for the latest phase update.
}

struct LivenessProbe {
  kind @0 :LivenessProbeKind;
  # Local liveness probe transport kind.

  command @1 :List(Text);
  # Command executed inside the running runtime instance for exec probes.

  port @2 :UInt16;
  # Local runtime-instance port checked by HTTP/TCP probes.

  path @3 :Text;
  # HTTP request path, ignored for exec/TCP probes and "/" when empty.

  intervalMs @4 :UInt64;
  # Probe cadence in milliseconds.

  timeoutMs @5 :UInt64;
  # Per-attempt timeout in milliseconds.

  failureThreshold @6 :UInt32;
  # Consecutive failures required before restart.

  startPeriodMs @7 :UInt64;
  # Warm-up delay before failures count.
}

enum LivenessProbeKind {
  exec @0;
  # Execute one command inside the running runtime instance.

  http @1;
  # Probe the runtime instance over HTTP and require a 2xx response.

  tcp @2;
  # Probe the runtime instance by establishing a TCP connection.
}

enum RestartPolicyName {
  no @0;
  # Do not restart failed workloads.

  always @1;
  # Always restart when the workload exits.

  onFailure @2;
  # Restart only on non-zero exit.

  unlessStopped @3;
  # Restart unless explicitly stopped.
}

struct RestartPolicy {
  name @0 :RestartPolicyName;
  # Restart policy selection.

  maxRetryCount @1 :Int32;
  # -1 indicates unset.
}

struct WorkloadSpec {
  id @0 :Data;
  # Workload UUID v4 as 16 bytes.

  name @1 :Text;
  # Human-readable workload name.

  image @2 :Text;
  # Execution image/binary identifier from the shared execution spec.

  state @3 :Text;
  # Current runtime state label.

  createdAt @4 :Text;
  # RFC3339 timestamp when the workload was created.

  command @5 :List(Text);
  # Command/argv for the workload entrypoint.

  nodeId @6 :Data;
  # 16-byte UUID of the node hosting the workload.

  nodeName @7 :Text;
  # Human-readable name of the hosting node.

  slotIds @8 :List(UInt64);
  # Scheduler slot identifiers reserved for the workload.

  cpuMillis @9 :UInt64;
  # Allocated CPU in milli-cores.

  memoryBytes @10 :UInt64;
  # Allocated memory in bytes.

  restartPolicy @11 :RestartPolicy;
  # Restart behavior for the workload.

  env @12 :List(EnvironmentVar);
  # Environment variables injected into the workload.

  secretFiles @13 :List(SecretFile);
  # Secret-backed files mounted into the workload.

  networks @14 :List(Data);
  # Required network UUIDs (16 bytes each).

  owner @15 :WorkloadOwner;
  # Exclusive controller owner for this workload row.

  updatedAt @16 :Text;
  # RFC3339 timestamp when the workload was last updated.

  gpu @17 :GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  gpuDeviceIds @18 :List(Text);
  # Allocated GPU device identifiers (UUIDs preferred).

  phaseReason @19 :Text;
  # Optional current lifecycle phase reason.

  phaseProgress @20 :Text;
  # Optional current lifecycle phase progress marker.

  taskEpoch @21 :UInt64;
  # Assignment generation for this workload identity.

  phaseVersion @22 :UInt64;
  # Monotonic lifecycle version incremented on each workload state transition.

  launchAttempt @23 :UInt64;
  # Monotonic launch attempt for this workload incarnation.

  lastTerminalObservedLaunch @24 :UInt64;
  # Last launch attempt observed as terminal, 0 means unset.

  terminationGracePeriodSecs @25 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @26 :List(Text);
  # Optional command executed inside the runtime instance before termination begins.

  volumes @27 :List(VolumeMount);
  # Named volumes mounted into the workload runtime.

  liveness @28 :LivenessProbe;
  # Optional local liveness probe executed by the hosting runtime.

  tty @29 :Bool;
  # Whether the workload runtime was created with an allocated terminal.

  leaseId @30 :Data;
  # 16-byte UUID of the prepared scheduler lease, empty when committed.

  leaseCoordinatorNodeId @31 :Data;
  # 16-byte UUID of the node that coordinated the prepared lease, empty when unset.

  executionPlatform @32 :Text = "oci";
  # Execution platform used to host this workload. Defaults to oci.

  isolationMode @33 :Text = "standard";
  # Isolation contract used to host this workload. Defaults to standard.

  isolationProfile @34 :Text;
  # Optional named isolation profile used when the workload requests sandboxed execution.

  ports @35 :List(PortBinding);
  # Node-local host port bindings requested by the workload.

  admissionGroupId @36 :Data;
  # 16-byte UUID of the admission group, empty for ungrouped workloads.

  admissionState @37 :AdmissionState;
  # Runtime adoption barrier state for grouped workload admission.

  registryAuth @38 :SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  executionMetadata @39 :ExecutionMetadata;
  # Immutable execution choices and assignment metadata retained across retries.
}

struct WorkloadStatus {
  id @0 :Data;
  # Workload UUID v4 as 16 bytes.

  name @1 :Text;
  # Human-readable workload name.

  image @2 :Text;
  # Execution image/binary identifier from the shared execution spec.

  state @3 :Text;
  # Current runtime state label.

  createdAt @4 :Text;
  # RFC3339 timestamp when the workload was created.

  updatedAt @5 :Text;
  # RFC3339 timestamp when the workload was last updated.

  nodeId @6 :Data;
  # 16-byte UUID of the node hosting the workload.

  nodeName @7 :Text;
  # Human-readable name of the hosting node.

  owner @8 :WorkloadOwner;
  # Exclusive controller owner for this workload row.

  phaseReason @9 :Text;
  # Optional current lifecycle phase reason.

  phaseProgress @10 :Text;
  # Optional current lifecycle phase progress marker.

  taskEpoch @11 :UInt64;
  # Assignment generation for this workload identity.

  phaseVersion @12 :UInt64;
  # Monotonic lifecycle version incremented on each workload state transition.

  launchAttempt @13 :UInt64;
  # Monotonic launch attempt for this workload incarnation.

  lastTerminalObservedLaunch @14 :UInt64;
  # Last launch attempt observed as terminal, 0 means unset.

  executionPlatform @15 :Text = "oci";
  # Execution platform used to host this workload. Defaults to oci.

  isolationMode @16 :Text = "standard";
  # Isolation contract used to host this workload. Defaults to standard.

  isolationProfile @17 :Text;
  # Optional named isolation profile used when the workload requests sandboxed execution.

}

struct WorkloadStartRequest {
  id @0 :Data;
  # Optional caller-selected workload UUID as 16 bytes, empty = coordinator rejects for shards.

  name @1 :Text;
  # Human-readable workload name.

  image @2 :Text;
  # Execution image/binary identifier from the shared execution spec.

  command @3 :List(Text);
  # Command/argv for the workload entrypoint.

  tty @4 :Bool;
  # Whether the workload runtime should allocate a terminal.

  cpuMillis @5 :UInt64;
  # Requested CPU in milli-cores.

  memoryBytes @6 :UInt64;
  # Requested memory in bytes.

  gpu @7 :GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  gpuDeviceIds @8 :List(Text);
  # Optional concrete GPU device identifiers.

  executionPlatform @9 :Text = "oci";
  # Execution platform requested by the caller. Defaults to oci.

  isolationMode @10 :Text = "standard";
  # Isolation contract requested by the caller. Defaults to standard.

  isolationProfile @11 :Text;
  # Optional named isolation profile.

  slotIds @12 :List(UInt64);
  # Optional preassigned scheduler slots.

  owner @13 :WorkloadOwner;
  # Controller owner for the resulting workload row.

  targetNodeId @14 :Data;
  # Required target node UUID as 16 bytes for service shard coordination.

  restartPolicy @15 :RestartPolicy;
  # Restart behavior for the workload.

  env @16 :List(EnvironmentVar);
  # Environment variables injected into the workload.

  secretFiles @17 :List(SecretFile);
  # Secret-backed files mounted into the workload.

  networks @18 :List(Data);
  # Required network UUIDs (16 bytes each).

  volumes @19 :List(VolumeMount);
  # Named volumes mounted into the workload runtime.

  ports @20 :List(PortBinding);
  # Node-local host port bindings requested by the workload.

  liveness @21 :LivenessProbe;
  # Optional local liveness probe executed by the hosting runtime.

  terminationGracePeriodSecs @22 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @23 :List(Text);
  # Optional command executed inside the runtime instance before termination begins.

  placement @24 :PlacementPolicy;
  # Hard placement policy retained so pinned targets still validate constraints.

  dependencies @25 :List(ServiceDependencyRequirement);
  # Service-template backends this workload must see locally before target admission succeeds.

  registryAuth @26 :SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  executionMetadata @27 :ExecutionMetadata;
  # Immutable execution choices and assignment metadata retained across retries.
}

struct ServiceDependencyRequirement {
  networkId @0 :Data;
  # 16-byte network UUID where the dependency must be routable.

  serviceName @1 :Text;
  # Owning service name used by service discovery.

  templateName @2 :Text;
  # Upstream task template name used by service discovery.
}

struct ServiceShardAssignmentRequest {
  ownerNodeId @0 :Data;
  # Generation owner UUID as 16 bytes.

  coordinatorNodeId @1 :Data;
  # Expected shard coordinator UUID as 16 bytes.

  serviceId @2 :Data;
  # Stable service UUID as 16 bytes.

  serviceEpoch @3 :UInt64;
  # Service generation being coordinated.

  shardIndex @4 :UInt64;
  # Deterministic shard index within this service generation.

  requests @5 :List(WorkloadStartRequest);
  # Pinned service-owned workload starts assigned to this coordinator.
}

struct ServiceShardAssignmentResponse {
  specs @0 :List(WorkloadSpec);
  # Workload rows created or reused by the shard coordinator, in request order.

  success @1 :Bool;
  # True when specs contains the successful coordinator result.

  failureKind @2 :ServiceShardAssignmentFailureKind;
  # Coordinator-side failure class when success is false.

  failureMessage @3 :Text;
  # Coordinator-side failure detail when success is false.
}

enum ServiceShardAssignmentFailureKind {
  hard @0;
  # Deterministic scheduler/application rejection, distinct from RPC handoff loss.

  retryable @1;
  # Coordinator accepted the request but scheduling prerequisites are still converging.

  capacity @2;
  # Coordinator accepted the request but target capacity is currently exhausted.
}

struct ServiceGenerationProgressRecord {
  id @0 :Data;
  # Stable progress-record UUID as 16 bytes.

  serviceId @1 :Data;
  # Stable service UUID as 16 bytes.

  serviceName @2 :Text;
  # Human-readable service name.

  serviceEpoch @3 :UInt64;
  # Service generation represented by this aggregate.

  nodeId @4 :Data;
  # Node UUID that owns the counted replicas.

  nodeName @5 :Text;
  # Human-readable node name for diagnostics.

  counts @6 :ServiceGenerationProgressCounts;
  # Service-level progress summary for the represented node and generation.

  detail @7 :Text;
  # Optional sparse diagnostic detail for terminal or blocked states.

  createdAt @8 :Text;
  # RFC3339 timestamp for this aggregate's first local publication.

  updatedAt @9 :Text;
  # RFC3339 timestamp for this aggregate's latest local publication.
}

struct ServiceGenerationProgressCounts {
  observed @0 :UInt64;
  # Total replicas represented by this node-local aggregate.

  running @1 :UInt64;
  # Replicas that reached Running.

  starting @2 :UInt64;
  # Replicas still in early launch phases such as Pending, Pulling, or Creating.

  blocked @3 :UInt64;
  # Replicas blocked before readiness, for example by unavailable local volumes.

  stopping @4 :UInt64;
  # Replicas currently stopping.

  terminal @5 :UInt64;
  # Replicas that reached a terminal or unrecoverable state.
}

struct WorkloadEvent {
  event @0 :EventType;
  # Type of workload event.

  spec @1 :WorkloadSpec;
  # Full workload definition payload.

  status @2 :WorkloadStatus;
  # Compact workload lifecycle status payload.

  id @3 :Data;
  # Workload identifier for remove events.

  admissionGroup @4 :AdmissionGroupRecord;
  # Durable all-or-nothing admission decision for a workload group.

  serviceProgress @5 :ServiceGenerationProgressRecord;
  # Compact per-node progress aggregate for one service generation.

  removedTaskEpoch @6 :UInt64;
  # Highest task assignment epoch removed by a remove event.

  enum EventType {
    upsertSpec @0;
    # Workload created or updated with the full workload definition.

    upsertStatus @1;
    # Workload lifecycle update carrying only the mutable status fields.

    remove @2;
    # Workload removed.

    upsertAdmissionGroup @3;
    # Group admission decision created or advanced.

    upsertServiceProgress @4;
    # Service generation progress aggregate created or advanced.
  }
}

struct WorkloadStopRequest {
  id @0 :Data;
  # Workload UUID as 16 bytes.

  owner @1 :WorkloadOwner;
  # Owner observed by the caller. The worker rejects a stop if ownership changed.

  taskEpoch @2 :UInt64;
  # Assignment generation the caller intends to stop.

  launchAttempt @3 :UInt64;
  # Launch within that assignment. A delayed stop must never affect a later launch.
}

struct WorkloadStatusRequest {
  id @0 :Data;
  # Workload UUID as 16 bytes.
}

struct WorkloadStatusResult {
  union {
    missing @0 :Void;
    # This node has not received the workload row yet.

    removed @1 :Void;
    # This node has a durable removal marker for the workload row.

    notOwned @2 :Data;
    # Current owner UUID when the workload row belongs to another node.

    status @3 :WorkloadStatus;
    # Exact persisted status for a workload owned by this node.
  }
}

struct WorkloadListRequest {
  states @0 :List(WorkloadStateFilter);
  # Lifecycle-state filters to apply to the workload listing.
}

struct WorkloadAssignmentBatchRequest {
  coordinatorNodeId @0 :Data;
  # Node UUID that prepared or owns this assignment delivery.

  targetNodeId @1 :Data;
  # Node UUID expected to apply every assignment in this batch.

  specs @2 :List(WorkloadSpec);
  # Full workload assignment rows to persist on the target node.

  view @3 :TopologySchema.ClusterViewId;
  # The target must have installed this view before it can start the assigned workloads.
}

struct WorkloadAssignmentBatchResponse {
  applied @0 :UInt64;
  # Number of assignment rows accepted by the target node.
}

enum WorkloadStateFilter {
  pending @0;
  # Workload is pending scheduling.

  creating @1;
  # Workload is being created.

  volumeUnavailable @2;
  # Workload is blocked on one or more node-local volumes.

  running @3;
  # Workload is running.

  stopping @4;
  # Workload is stopping.

  paused @5;
  # Workload is paused.

  stopped @6;
  # Workload is stopped.

  failed @7;
  # Workload failed.

  exited @8;
  # Workload exited normally.

  unknown @9;
  # Unknown workload state.
}

# Shared execution metadata preserved across controller revisions and workload retries.
struct ExecutionMetadata {
  resolved @0 :ResolvedExecution;
  # Immutable artifacts selected once for the controller revision.

  sandboxPolicy @1 :SandboxPolicy;
  # Requested filesystem and network restrictions, without decrypted values.

  assignment @2 :ExecutionAssignment;
  # Exact node runtime and resource charge retained before launch.
}

struct ResolvedExecution {
  sourceReference @0 :Text;
  # Original application image reference used for authorization.

  imageDigest @1 :Text;
  # Verified application index or manifest digest.

  bootBundleReference @2 :Text;
  # Approved boot repository and index digest, empty for OCI execution.

  preparationFormat @3 :UInt32;
  # Filesystem preparation format selected by this revision.

  sandboxPolicy @4 :SandboxPolicy;
  # Policy resolved for this immutable execution revision.

  imagePlatforms @5 :List(ImagePlatformManifest);
  # Linux manifests covered by the image or index authorized at submission.
}

struct ImagePlatformManifest {
  architecture @0 :Text;
  # Normalized Linux architecture used by node placement.

  manifestDigest @1 :Text;
  # Immutable application manifest, never a newly resolved tag.

  bootManifestDigest @2 :Text;
  # Matching boot manifest covered by the approved index, or empty for OCI execution.
}

struct SandboxPolicy {
  directory @0 :Data;
  # Optional working directory inside the workload filesystem.

  paths @1 :List(SandboxPathRule);
  # Filesystem grants applied by the enforcement helper.

  blockNetwork @2 :Bool;
  # Blocks workload networking when set.

  hasDirectory @3 :Bool;
  # Distinguishes an absent working directory from a supplied empty path.
}

struct SandboxPathRule {
  path @0 :Data;
  # File or directory path inside the workload filesystem.

  file @1 :Bool;
  # Distinguishes a single file grant from a directory grant.

  access @2 :SandboxAccess;
  # Permitted operations at this path.

  optional @3 :Bool;
  # Allows the helper to skip this grant if the path is absent from the workload.
}

enum SandboxAccess {
  read @0;
  # Grants read access without write access.

  write @1;
  # Grants write access without read access.

  readWrite @2;
  # Grants both read and write access.
}

struct ExecutionAssignment {
  platform @0 :SelectedExecutionPlatform;
  # Platform manifests frozen before the first workload launch.

  contract @1 :TopologySchema.RuntimeSupportContract;
  # Exact backend capabilities and measured overhead accepted by admission.

  resources @2 :RuntimeReservation;
  # Application limits and reserved totals calculated using that overhead.
}

struct SelectedExecutionPlatform {
  architecture @0 :Text;
  # Linux CPU architecture selected for this workload.

  imageManifestDigest @1 :Text;
  # Application manifest selected from the saved image index.

  bootManifestDigest @2 :Text;
  # Matching boot manifest, empty for OCI execution.
}

struct RuntimeReservation {
  applicationCpuMillis @0 :UInt64;
  # CPU budget enforced for the application process.

  applicationMemoryBytes @1 :UInt64;
  # Memory budget enforced for the application process.

  reservedCpuMillis @2 :UInt64;
  # Host CPU reservation including measured runtime overhead.

  reservedMemoryBytes @3 :UInt64;
  # Host memory reservation including guest and host allowances.

  guestMemoryBytes @4 :UInt64;
  # Rounded guest RAM, zero for OCI execution.

  vcpus @5 :UInt32;
  # Guest CPU count, zero for OCI execution.
}
