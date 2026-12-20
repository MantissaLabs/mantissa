@0xf934ee53cdab0910;

using Workload = import "workload.capnp";
using import "store.capnp".MvRegRow;

interface Services {
  list @0 (includeStopped :Bool = false) -> (services :List(ServiceSpec));
  # List current service specs, excluding stopped services unless requested.

  delete @1 (ids :List(Data)); # Each entry is a 16-byte service UUID
  # Delete services by UUID.

  deploy @2 (spec :ServiceDeploySpec) -> (
    serviceId :Data,
    outcome :DeployOutcome,
    detail :Text
  );
  # Deploy or update a service and return the resolved outcome.

  inspect @3 (selector :Text) -> (service :ServiceSpec);
  # Inspect one service by UUID text or exact service name.

  status @4 (serviceId :Data) -> (snapshot :ServiceStatusSnapshot);
  # Fetch one service and its task-template progress by deterministic UUID.

  reportAutoscaleSignal @5 (signal :AutoscaleSignal) -> (
    accepted :Bool,
    detail :Text
  );
  # Internal owner-directed autoscale signal. This is not an operator API.

  tasks @6 (selector :Text) -> (result :ServiceTasksResult);
  # List observed tasks for a service name or UUID, including retained stopped tasks.

  selectExecTask @7 (selector :Text, template :Text, hasReplica :Bool, replica :UInt16)
      -> (result :ServiceExecTaskResult);
  # Select one running task by service name or UUID without starting a command. Used for
  # example when a client wants to exec in a task within a service without fetching the
  # full list of tasks first.
}

struct ServiceExecTaskResult {
  union {
    task @0 :ServiceExecTask;
    # A running task was selected from this node's replicated state: it can still stop before exec.

    notFound @1 :Text;
    # The service or explicitly requested template does not exist: text explains which is missing.

    invalidRequest @2 :Text;
    # A service/template name is empty, a requested replica is zero, or template selection is ambiguous.

    noRunningTask @3 :Text;
    # The service exists but has no configured templates or no running task matching the selection.
  }
}

struct ServiceExecTask {
  id @0 :Data;
  # Full task UUID to pass unchanged to Task.exec.

  template @1 :Text;
  # Configured template that owns the selected task.

  replica @2 :UInt16;
  # One-based replica number to display with the selected task UUID.
}

struct ServiceTasksResult {
  union {
    tasks @0 :List(ServiceTask);
    # An existing service has an empty list when this node sees no task records.

    notFound @1 :Void;
    # No service matches the exact name or UUID in this node's replicated state.
  }
}

struct ServiceTask {
  id @0 :Data;
  # Full task UUID for inspection, logs, and other task commands.

  name @1 :Text;
  # Name recorded on this task instance.

  template @2 :Text;
  # Service template that created this replica.

  replica @3 :UInt16;
  # Replica number within the template.

  generation @4 :UInt64;
  # Service generation that created this task, including older retained generations.

  image @5 :Text;
  # Image recorded on the task, which may differ from the current service manifest.

  state @6 :Text;
  # Observed lifecycle state. Exited tasks include their code as "exited:<code>".

  nodeId @7 :Data;
  # Full UUID of the node assigned to run this task.

  nodeName @8 :Text;
  # Assigned node's recorded name, or empty if unavailable.

  phaseReason @9 :Text;
  # Explanation of the current lifecycle state, or empty if unavailable.

  phaseProgress @10 :Text;
  # Latest progress detail, or empty if unavailable.

  createdAt @11 :Text;
  # Timestamp at which this task record was created.

  updatedAt @12 :Text;
  # Timestamp of the most recent recorded task update.
}

struct TaskTemplate {
  name @0 :Text;
  # Logical template name (free-form string)

  image @1 :Text;
  # Container image reference (e.g. ghcr.io/org/app:tag)

  executionPlatform @28 :Text = "oci";
  # Runtime platform requested by every replica of this template.

  isolationMode @29 :Text = "standard";
  # Isolation mode applied to the application and later exec commands.

  isolationProfile @30 :Text;
  # Optional profile within the requested platform and isolation mode.

  command @2 :List(Text);
  # Container command/args, each entry a UTF-8 string

  dependsOn @18 :List(Text);
  # Template names within the same service that must become ready before this template starts.

  replicas @3 :UInt16;
  # Desired replica count for this template

  cpuMillis @4 :UInt64;
  # Requested CPU in milli-cores per replica (0 uses scheduler default)

  memoryBytes @5 :UInt64;
  # Requested memory in bytes per replica (0 uses scheduler default)

  restartPolicy @6 :RestartPolicy;
  # Desired runtime restart behaviour (optional)

  env @7 :List(Workload.EnvironmentVar);
  # Environment variables (literal or secret-backed)

  secretFiles @8 :List(Workload.SecretFile);
  # Secret-backed file projections

  networks @9 :List(TaskTemplateNetwork);
  # Required overlay networks with user-facing alias and canonical UUID

  readiness @10 :ReadinessProbe;
  # Optional distributed readiness probe used to admit service backends.

  liveness @11 :LivenessProbe;
  # Optional local liveness probe used to restart unhealthy runtime instances.

  publicPort @12 :UInt16;
  # Optional host-facing service port (0 disables public exposure)

  publicProtocol @13 :PublicProtocol;
  # Transport protocol(s) for public port (defaults to tcp)

  publicSourceCidrs @31 :List(Text);
  # Source networks requested for the public port. An empty list requests local access only.

  publicIngress @24 :PublicIngressPolicy;
  # Nodes that publish publicPort into the host-facing NodePort dataplane.

  publicIngressPool @25 :Text;
  # Ingress pool name when publicIngress is ingressPool.

  gpu @14 :Workload.GpuRequest;
  # Whole GPUs required by this workload. Each device must satisfy every constraint.

  terminationGracePeriodSecs @15 :UInt32;
  # Optional graceful shutdown timeout in seconds, 0 uses the runtime default.

  preStopCommand @16 :List(Text);
  # Optional command executed inside the runtime instance before termination begins.

  volumes @17 :List(Workload.VolumeMount);
  # Named volumes mounted into each replica of this template.

  tty @19 :Bool;
  # Allocate a terminal for the replica entrypoint.

  placement @20 :Workload.PlacementPolicy;
  # Generic workload placement policy shared with jobs and agents.

  servicePlacementPreferences @21 :List(ServicePlacementPreference);
  # Service-only soft hints evaluated before the generic strategy breaks ties.

  ports @22 :List(Workload.PortBinding);
  # Node-local host port bindings for each replica of this template.

  autoscale @23 :AutoscalePolicy;
  # Optional horizontal autoscale policy. Empty means autoscaling is disabled.

  registryAuth @26 :Workload.SecretRef;
  # Name and optional version of the secret used to authenticate image pulls.
  # When unset, use node credentials or anonymous access.

  executionMetadata @27 :Workload.ExecutionMetadata;
  # Saved image choices and sandbox restrictions inherited by controller attempts.
}

struct AutoscalePolicy {
  minReplicas @0 :UInt16;
  # Lower desired replica bound for this template.

  maxReplicas @1 :UInt16;
  # Upper desired replica bound for this template.

  cooldownSecs @2 :UInt64;
  # Minimum seconds between accepted scale decisions.

  scaleDownStabilizationSecs @3 :UInt64;
  # Quiet period required before reducing desired replicas.

  sampleWindowSecs @4 :UInt64;
  # Minimum seconds between hot sample windows.

  triggerWindows @5 :UInt32;
  # Consecutive hot sample windows required before sending a hot signal.

  metrics @6 :List(AutoscaleMetric);
  # Metric targets evaluated by the autoscale owner.
}

struct AutoscaleMetric {
  kind @0 :AutoscaleMetricKind;
  # Built-in metric source.

  targetPercent @1 :UInt16;
  # Target utilization percentage.
}

enum AutoscaleMetricKind {
  cpu @0;
  # CPU utilization against requested milli-cores.

  memory @1;
  # Memory utilization against requested bytes.
}

struct AutoscaleSignal {
  serviceId @0 :Data;
  # 16-byte service UUID.

  serviceEpoch @1 :UInt64;
  # Service generation observed by the signal sender.

  templateName @2 :Text;
  # Task template name inside the service.

  nodeId @3 :Data;
  # 16-byte node UUID that observed the local aggregate.

  kind @4 :AutoscaleSignalKind;
  # Signal cadence class.

  reason @5 :AutoscaleSignalReason;
  # Primary reason the signal was emitted.

  runningReplicas @6 :UInt32;
  # Local running replica count for the service/template.

  readyReplicas @7 :UInt32;
  # Local replicas treated as ready for autoscale coverage. The current sampler
  # reports running replicas after the service generation has passed readiness.

  hotReplicas @8 :UInt32;
  # Local replicas currently above a configured threshold.

  cpuRequestedMillisTotal @9 :UInt64;
  # Local requested CPU sum for the service/template.

  cpuObservedMillisEwma @10 :UInt64;
  # Smoothed local observed CPU milli-core usage.

  memoryRequestedBytesTotal @11 :UInt64;
  # Local requested memory sum for the service/template.

  memoryObservedBytesEwma @12 :UInt64;
  # Smoothed local observed memory usage.

  observedAtUnixMs @13 :UInt64;
  # Sender-side observation timestamp in milliseconds since the Unix epoch.

  servicePhaseVersion @14 :UInt64;
  # Service phase version observed by the signal sender.
}

enum AutoscaleSignalKind {
  hot @0;
  # Threshold-triggered signal.

  summary @1;
  # Slow quiet summary used for conservative downscale.
}

enum AutoscaleSignalReason {
  cpuHigh @0;
  # CPU threshold crossed.

  memoryHigh @1;
  # Memory threshold crossed.

  quiet @2;
  # Slow summary with no hot local aggregate.
}

struct TaskTemplateNetwork {
  name @0 :Text;
  # User-facing network alias declared in the service manifest.

  networkId @1 :Data;
  # Required overlay network UUID as a 16-byte binary identifier.
}

enum ReadinessProbeKind {
  http @0;
  # Probe the backend over HTTP and require a 2xx response.

  tcp @1;
  # Probe the backend by establishing a TCP connection.
}

struct ReadinessProbe {
  kind @0 :ReadinessProbeKind;
  # Transport style used by distributed discovery probes.

  port @1 :UInt16;
  # Backend port probed from discovery.

  path @2 :Text;
  # HTTP request path, ignored for TCP probes and "/" when empty.

  intervalMs @3 :UInt64;
  # Probe cadence in milliseconds.

  timeoutMs @4 :UInt64;
  # Per-attempt timeout in milliseconds.

  failureThreshold @5 :UInt32;
  # Consecutive failures required before the backend is withdrawn.
}

struct LivenessProbe {
  kind @0 :LivenessProbeKind;
  # Local liveness probe transport kind.

  command @1 :List(Text);
  # Command executed inside the running runtime instance for exec probes.

  port @2 :UInt16;
  # Local runtime port checked by HTTP/TCP probes.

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

enum PublicProtocol {
  tcp @0;
  # TCP only.

  udp @1;
  # UDP only.

  tcpUdp @2;
  # Support both TCP and UDP.
}

enum PublicIngressPolicy {
  allNodes @0;
  # Publish publicPort from every node that realizes the network.

  taskNodes @1;
  # Publish publicPort only from nodes with a healthy selected backend.

  ingressPool @2;
  # Publish publicPort only from nodes selected by a named ingress pool.
}

enum ServicePlacementPreference {
  serviceAffinity @0;
  # Prefer nodes that already run replicas from the same service.

  serviceAntiAffinity @1;
  # Prefer nodes that currently run fewer replicas from the same service.

  taskAffinity @2;
  # Prefer nodes that already run replicas from the same task template.

  taskAntiAffinity @3;
  # Prefer nodes that currently run fewer replicas from the same task template.
}

enum RestartPolicyName {
  no @0;
  # Do not restart failed tasks.

  always @1;
  # Always restart when the task exits.

  onFailure @2;
  # Restart only on non-zero exit.

  unlessStopped @3;
  # Restart unless explicitly stopped.
}

struct RestartPolicy {
  name @0 :RestartPolicyName;
  # Restart policy selection.

  maxRetryCount @1 :Int32;
  # -1 indicates unset for policies that support retries.
}

enum RolloutOrder {
  startFirst @0;
  # Launch the replacement replica before stopping the previous one.

  stopFirst @1;
  # Stop the previous replica before launching the replacement.
}

struct RollingUpdatePolicy {
  parallelism @0 :UInt16;
  # Maximum replica slots updated concurrently.

  order @1 :RolloutOrder;
  # Replacement ordering for each slot.

  maxFailures @2 :UInt16;
  # Maximum failed rollout steps before marking the rollout failed.

  autoRollback @3 :Bool;
  # When true, automatically roll back to the previous template on failure.
}

enum UpdateStrategyMode {
  rolling @0;
  # Rolling update strategy.
}

struct UpdateStrategy {
  mode @0 :UpdateStrategyMode;
  # Selected update strategy implementation.

  rolling @1 :RollingUpdatePolicy;
  # Rolling update policy parameters.
}

enum ServiceStatus {
  deploying @0;
  # Service is deploying or reconciling.

  volumeUnavailable @1;
  # Service is blocked on one or more node-local volumes.

  running @2;
  # Service is healthy and running.

  stopping @3;
  # Service is stopping.

  stopped @4;
  # Service is stopped.

  failed @5;
  # Service failed to deploy or reconcile.
}

enum RolloutPhase {
  idle @0;
  # No rollout currently in progress.

  rollingForward @1;
  # Service is progressing through forward replacement steps.

  rollingBack @2;
  # Service is restoring the previous generation after rollout failure.

  failed @3;
  # Rollout failed and could not complete rollback.
}

struct RolloutState {
  phase @0 :RolloutPhase;
  # Current rollout phase.

  totalSteps @1 :UInt32;
  # Total replacement/removal steps planned for the rollout.

  completedSteps @2 :UInt32;
  # Number of rollout steps completed successfully.

  failedSteps @3 :UInt32;
  # Number of rollout steps that failed.

  maxFailures @4 :UInt16;
  # Maximum failed rollout steps tolerated before failure.

  lastError @5 :Text;
  # Most recent rollout failure reason when one is known.
}

struct ServiceTaskProgress {
  name @0 :Text;
  # Task template name.

  desired @1 :UInt32;
  # Desired replica count declared by the template.

  assigned @2 :UInt32;
  # Replica slots currently assigned to workload identifiers.

  pending @3 :UInt32;
  # Assigned replicas waiting for scheduling or launch.

  pulling @4 :UInt32;
  # Assigned replicas pulling their image.

  creating @5 :UInt32;
  # Assigned replicas being created by a runtime.

  volumeUnavailable @6 :UInt32;
  # Assigned replicas blocked on node-local volume availability.

  running @7 :UInt32;
  # Assigned replicas currently running.

  paused @8 :UInt32;
  # Assigned replicas paused by the runtime.

  stopping @9 :UInt32;
  # Assigned replicas stopping.

  stopped @10 :UInt32;
  # Assigned replicas stopped.

  failed @11 :UInt32;
  # Assigned replicas that failed.

  exited @12 :UInt32;
  # Assigned replicas that exited with a code.

  unknown @13 :UInt32;
  # Assigned replicas whose current phase could not be resolved.

  detail @14 :Text;
  # First useful phase reason or progress detail observed for this template.
}

struct ServiceStatusSnapshot {
  service @0 :ServiceSpec;
  # Current service spec.

  tasks @1 :List(ServiceTaskProgress);
  # Task-template aggregate progress for the current service generation.
}

enum RescheduleReason {
  missingReplicas @0;
  # Too few replicas are running.

  excessReplicas @1;
  # Too many replicas are running.

  drift @2;
  # Configuration drift detected.
}

struct RescheduleLock {
  holderId @0 :Data;
  # 16-byte UUID of the lock holder.

  holderName @1 :Text;
  # Human-readable name of the lock holder.

  token @2 :Data;
  # Opaque lock token for compare-and-swap.

  issuedAt @3 :Text;
  # RFC3339 timestamp when the lock was issued.

  expiresAt @4 :Text;
  # RFC3339 timestamp when the lock expires.

  reason @5 :RescheduleReason;
  # Reason the lock was acquired.
}

struct PreviousGeneration {
  manifestId @0 :Data;
  # Manifest revision UUID (16 bytes) for the prior generation.

  manifestName @1 :Text;
  # Human-readable manifest name for the prior generation.

  taskTemplates @2 :List(TaskTemplate);
  # Prior desired task templates used for rollback and redeploy planning.

  replicaIds @3 :List(Data);
  # Prior service replica UUIDs (16 bytes each).

  updateStrategy @4 :UpdateStrategy;
  # Prior rollout strategy retained for rollback reconstruction.

  deploymentPolicy @5 :Workload.DeploymentPolicy;
  # Prior deployment deadline policy retained for rollback reconstruction.

  serviceEpoch @6 :UInt64;
  # Causal generation counter for the prior service generation.

  status @7 :ServiceStatus;
  # Prior lifecycle status restored after rollback when needed.

  admissionPolicy @8 :Workload.AdmissionPolicy;
  # Prior workload admission policy retained for rollback reconstruction.

  replicaAssignmentSegments @9 :List(ReplicaAssignmentSegment);
  # Compact prior replica id ranges derived from service id, epoch, template, and replica number.

  supersededEpoch @10 :UInt64;
  # Highest later generation the prior service row had replaced before this rollout.
}

struct ReplicaAssignmentSegment {
  templateName @0 :Text;
  # Task template name covered by this compact assignment range.

  firstReplica @1 :UInt16;
  # First one-based replica number in the range.

  replicaCount @2 :UInt16;
  # Number of consecutive replicas in the range.
}

struct ServiceSpec {
  id @0 :Data;
  # Deterministic service UUID (16 bytes)

  manifestId @1 :Data;
  # Manifest revision UUID (16 bytes)

  manifestName @2 :Text;
  # Current manifest/service name

  serviceName @3 :Text;
  # Service identifier

  taskTemplates @4 :List(TaskTemplate);
  # Desired task templates composing the service.

  replicaIds @5 :List(Data);
  # Current service replica UUIDs (16 bytes each)

  updatedAt @6 :Text;
  # RFC3339 timestamp when this spec was last updated

  status @7 :ServiceStatus;
  # Current lifecycle status.

  rescheduleLock @8 :RescheduleLock;
  # Active reschedule lock (empty when unlocked).

  updateStrategy @9 :UpdateStrategy;
  # Strategy used for service rollout updates.

  serviceEpoch @10 :UInt64;
  # Causal generation counter incremented on each new deployment manifest.

  phaseVersion @11 :UInt64;
  # Monotonic phase counter within one deployment generation.

  rollout @12 :RolloutState;
  # Rollout progress and last failure diagnostics.

  statusDetail @13 :Text;
  # Human-readable detail describing why the current lifecycle status is blocked or waiting.

  previousGeneration @14 :PreviousGeneration;
  # Prior generation snapshot retained while a new generation is still being executed.

  admissionPolicy @15 :Workload.AdmissionPolicy;
  # Workload admission contract selected by the manifest.

  replicaAssignmentSegments @16 :List(ReplicaAssignmentSegment);
  # Compact replica id ranges derived from service id, epoch, template, and replica number.

  deploymentPolicy @17 :Workload.DeploymentPolicy;
  # Controller-owned deployment deadline policy selected by the manifest.

  supersededEpoch @18 :UInt64;
  # Highest later generation this service row has replaced, or zero when there is none.
  # Workers can stop its tasks and the next deployment must allocate a later epoch.
}

struct ServiceEvent {
  serviceId @0 :Data;
  # UUID of the service whose state the sender committed.

  register @1 :MvRegRow;
  # Each entry carries an encoded ServiceSpec and the vector clock of that version.
}

struct ServiceDeploySpec {
  manifestId @0 :Data;
  # 16-byte UUID identifying the manifest revision

  manifestName @1 :Text;
  # Human readable manifest/service name

  serviceName @2 :Text;
  # Service identifier

  taskTemplates @3 :List(TaskTemplate);
  # Desired task templates composing the service.

  updateStrategy @4 :UpdateStrategy;
  # Desired rollout strategy for this deployment generation.

  requiredNetworks @5 :List(Workload.NetworkRequirement);
  # Networks referenced by the manifest that the service controller must provision before placement.

  admissionPolicy @6 :Workload.AdmissionPolicy;
  # Workload admission contract selected by the manifest.

  deploymentPolicy @7 :Workload.DeploymentPolicy;
  # Controller-owned deployment deadline policy selected by the manifest.
}

enum DeployOutcome {
  accepted @0;
  # Deployment was accepted and reconciliation started.

  unchanged @1;
  # Requested spec already matches the running service.
}
