@0x9296bb4064285c8a;

# Guest control entry point available before any workload has been configured.
interface Guest {
  handshake @0 (expected :Identity)
      -> (actual :Identity, session :Session, sandboxReady :Bool);
  # Grant a workload session only when the protocol, guest build, and boot match.
  # sandboxReady reports whether the trusted helper applied the required kernel restrictions.
}

# Workload operations granted after a successful guest identity check.
interface Session {
  configure @0 (configuration :Configuration) -> ();
  # Apply one immutable configuration before starting the workload.
  # Retrying the same configuration completes any interrupted guest setup.

  start @1 () -> (status :Status);
  # Start the configured workload once, or return its retained status on retry.

  inspect @2 () -> (status :Status);
  # Read workload status, including the exit result retained after termination.

  stop @3 (graceMillis :UInt32) -> (status :Status);
  # Allow up to five minutes for graceful termination before killing descendants.
  # Reap all children and flush the workload filesystem before returning.

  logs @4 (cursor :UInt64, follow :Bool) -> (batch :LogBatch);
  # Read retained output from a cursor. With follow set, wait for output or EOF.

  exec @5 (request :ExecRequest) -> (result :ExecResult);
  # Run noninteractive arguments with a deadline between 1ms and five minutes.
  # Terminate all exec descendants before returning, including detached children.

  usage @6 () -> (sample :Usage);
  # Read counters for the application cgroup without including guest init or allocated RAM.

  execStream @7 (request :StreamExecRequest) -> (process :ExecStream, input :ProcessInput);
  # Start one command under the workload policy and grant access to its standard streams.
  # Releasing the process capability or closing its connection cancels the command.

  attach @8 (stdin :Bool) -> (input :ProcessInput, cursor :UInt64, tty :Bool);
  # Attach to the running workload and return the cursor for following its new output.
  # A caller requesting stdin owns the workload's only writer until it disconnects.
}

struct ExecRequest {
  id @0 :Data;
  # Unique 16-byte host request UUID. The host never replays an uncertain exec.

  command @1 :List(Text);
  # Program name followed by its arguments.

  timeoutMillis @2 :UInt32;
  # Deadline for the command, including collection of its output.
}

struct StreamExecRequest {
  id @0 :Data;
  # Unique 16-byte host request UUID. The host never replays an uncertain exec.

  command @1 :List(Text);
  # Program name followed by its arguments.

  stdin @2 :Bool;
  # Allocate a writable input pipe or accept input on the terminal.

  stdout @3 :Bool;
  # Return standard output when using pipes.

  stderr @4 :Bool;
  # Return standard error when using pipes.

  terminal @5 :TerminalSize;
  # Allocate a pseudoterminal when present, combining standard output and error.
}

struct TerminalSize {
  width @0 :UInt16;
  # Nonzero number of terminal columns.

  height @1 :UInt16;
  # Nonzero number of terminal rows.
}

# One admitted exec, owned by its dedicated guest connection.
interface ExecStream {
  read @0 () -> (frame :ExecFrame);
  # Wait for a bounded output chunk or for both output streams to close.

  wait @1 () -> (exitCode :Int32);
  # Return the retained exit status after reaping the child and stopping its descendants.
}

# Input and terminal controls for one workload or exec attachment.
interface ProcessInput {
  write @0 (bytes :Data) -> ();
  # Write at most 16 KiB to the attached process's input.

  closeInput @1 () -> ();
  # Close the input pipe or deliver EOF through the terminal's canonical mode.

  resize @2 (size :TerminalSize) -> ();
  # Apply new dimensions to the pseudoterminal.
}

struct ExecFrame {
  union {
    end @0 :Void;
    # The process has closed its output streams.

    chunk @1 :ExecChunk;
    # One chunk available on the selected stream.
  }
}

struct ExecChunk {
  output @0 :ExecOutput;
  # Pipe or combined terminal that produced these bytes.

  bytes @1 :Data;
  # At most 16 KiB of raw output.
}

enum ExecOutput {
  stdout @0;
  # Bytes from standard output when using pipes.

  stderr @1;
  # Bytes from standard error when using pipes.

  terminal @2;
  # Combined terminal output, including input echo when enabled.
}

struct Usage {
  sampledAtUnixMs @0 :UInt64;
  # Guest wall-clock time when the application counters were read.

  cpuUsageNanos @1 :UInt64;
  # Cumulative application CPU time, including exec descendants.

  memoryCurrentBytes @2 :UInt64;
  # Application cgroup memory charged at the time of the sample.
}

# Exact protocol and guest build expected by the host for one VM boot.
struct Identity {
  protocol @0 :Text;
  # Explicit protocol identity, changed for incompatible wire or behavior changes.

  build @1 :Text;
  # Guest build identity selected from the verified artifact manifest.

  launch @2 :Text;
  # Unique identity supplied by the host in the kernel arguments for this boot.
}

# One environment variable passed to the workload and its exec commands.
struct Environment {
  name @0 :Text;
  # Nonempty variable name without equals signs or NUL bytes.

  value @1 :Text;
  # Variable value, which may be empty but cannot contain NUL bytes.
}

# Address configuration for one guest link identified by its assigned MAC.
struct Network {
  mac @0 :Data;
  # Six-byte unicast MAC assigned by the host to the Firecracker interface.

  address @1 :Text;
  # Numeric IPv4 or IPv6 address allocated by Mantissa.

  prefix @2 :UInt8;
  # Subnet prefix length for the address family.

  mtu @3 :UInt32;
  # Interface MTU in bytes, shared by all addresses on the same MAC.
}

# Routes are attached to the host-assigned MAC rather than a Linux interface name.
struct Route {
  mac @0 :Data;
  # Interface used for this destination and gateway.

  destination @1 :Text;
  # Numeric network address. A zero prefix selects the default route.

  prefix @2 :UInt8;
  # Prefix length for the destination address family.

  gateway @3 :Text;
  # Numeric next-hop address, or empty for a directly reachable destination.
}

# Supported filesystems are mounted without formatting guest storage.
enum Filesystem {
  ext4 @0;
  # Application disks and persistent ext4 filesystems.

  xfs @1;
  # Persistent XFS filesystems supplied by the volume layer.
}

# Disk order may change without changing the intended application filesystem.
struct ApplicationDisk {
  driveId @0 :Text;
  # Reserved Firecracker API name for the application disk.

  filesystemUuid @1 :Text;
  # UUID that must match the ext4 superblock before mounting the application root.

  serial @2 :Text;
  # Virtio serial derived from the host backing file metadata before launch.
}

# A persistent block attachment is identified independently of guest device names.
struct BlockMount {
  driveId @0 :Text;
  # Logical Firecracker API name assigned to this attachment.

  filesystem @1 :Filesystem;
  # Filesystem already present on the attached device.

  filesystemUuid @2 :Text;
  # Expected filesystem UUID checked before a mount or configuration retry.

  target @3 :Text;
  # Absolute mount destination inside the application root.

  readOnly @4 :Bool;
  # Prevents guest writes when the volume layer granted only read access.

  serial @5 :Text;
  # Guest-visible serial, independent of the Firecracker API drive name.

  ownership @6 :MountOwnership;
  # Root directory metadata applied before the guest application uses the filesystem.
}

struct MountOwnership {
  uid @0 :UInt32;
  # User that owns the mounted filesystem root inside the guest.

  gid @1 :UInt32;
  # Group that owns the mounted filesystem root inside the guest.

  mode @2 :UInt32;
  # Directory permission bits, including set-group-ID for group-managed volumes.
}

# Limits apply to the main process and every later exec command together.
struct Limits {
  cpuMillis @0 :UInt64;
  # CPU quota expressed in milliunits of one CPU.

  memoryBytes @1 :UInt64;
  # Hard application memory limit with guest swap disabled.

  processes @2 :UInt32;
  # Maximum number of application processes and threads.
}

# Plaintext is bounded in transit and never written to the application disk.
struct SecretFile {
  target @0 :Text;
  # Absolute file destination inside the application root.

  bytes @1 :Data;
  # Sensitive contents projected from guest tmpfs.

  mode @2 :UInt32;
  # File permissions without special mode bits.

  uid @3 :UInt32;
  # Numeric file owner.

  gid @4 :UInt32;
  # Numeric file group.
}

# Filesystem grants retain the same access meaning as the host's resolved policy.
enum SandboxAccess {
  read @0;
  # Permit reading the selected file or directory tree.

  write @1;
  # Permit modifying the selected file or directory tree.

  readWrite @2;
  # Permit reading and modifying the selected file or directory tree.
}

# A file grant must not accidentally expose the siblings of that file.
struct SandboxPath {
  path @0 :Text;
  # Absolute path inside the application root.

  file @1 :Bool;
  # Selects one file instead of a directory tree.

  access @2 :SandboxAccess;
  # Requested filesystem operations for this path.

  optional @3 :Bool;
  # Allows the helper to skip this grant if the path is absent from the guest.
}

# The supervisor retains typed grants for the main process and every later exec.
struct SandboxPolicy {
  workingDirectory @0 :Text;
  # Configured process directory, or empty when the policy does not override it.

  paths @1 :List(SandboxPath);
  # Explicit file and directory grants applied by the trusted sandbox helper.

  blockNetwork @2 :Bool;
  # Requires kernel enforcement of blocked application network access.
}

# Workload settings applied before the supervisor accepts a start request.
struct Configuration {
  command @0 :List(Text);
  # Executable and separate arguments, passed directly without shell parsing.

  environment @1 :List(Environment);
  # Complete environment for the workload and later exec commands.

  directory @2 :Text;
  # Absolute working directory inside the workload root filesystem.

  uid @3 :UInt32;
  # Numeric user ID applied after entering the workload root.

  gid @4 :UInt32;
  # Numeric primary group ID applied before execution.

  networks @5 :List(Network);
  # Guest link addresses and MTUs that must be configured before workload start.

  dnsServers @6 :List(Text);
  # Numeric resolver addresses written to the workload's resolv.conf.

  application @7 :ApplicationDisk;
  # Verified disk identity used for the application's root filesystem.

  mounts @8 :List(BlockMount);
  # Persistent block filesystems attached before secrets and processes are prepared.

  routes @9 :List(Route);
  # Routes installed after interface addresses and MTUs.

  groups @10 :List(UInt32);
  # Supplementary numeric groups inherited by all application commands.

  stopSignal @11 :Int32;
  # Application stop signal before the host-supplied grace period expires.

  limits @12 :Limits;
  # Shared application cgroup limits that do not include the supervisor.

  secrets @13 :List(SecretFile);
  # Sensitive files mounted read-only from guest memory.

  sandboxPolicy @14 :SandboxPolicy;
  # Present only when additional application sandbox enforcement was requested.

  openStdin @15 :Bool;
  # Keep the main process's input available across attachments until explicit EOF.

  tty @16 :Bool;
  # Give the main process a controlling terminal with combined output in stdout logs.

  gpuCount @17 :UInt32;
  # Number of assigned GPUs whose guest driver devices the application needs.
}

# Workload lifecycle retained independently of the host control connection.
enum Phase {
  awaitingConfiguration @0;
  # Guest control is ready, but workload configuration has not completed.

  configured @1;
  # Workload filesystems and networks are ready for the first start request.

  running @2;
  # The workload process has started and its exit has not been observed.

  stopping @3;
  # Shutdown has begun and new exec requests are rejected.

  exited @4;
  # The workload exited, or the host stopped this boot before workload start.
}

# Most recently observed workload state, available after host reconnects.
struct Status {
  phase @0 :Phase;
  # Current workload lifecycle phase.

  pid @1 :UInt32;
  # Workload PID, retained after exit. Zero means the workload never started.

  exitCode @2 :Int32;
  # Meaningful only after exit. Signals are represented as 128 plus the signal.
}

# Workload pipe from which the supervisor read an output chunk.
enum Output {
  stdout @0;
  # Bytes read from the workload's standard output pipe.

  stderr @1;
  # Bytes read from the workload's standard error pipe.
}

# One output chunk retained in the supervisor's bounded log buffer.
struct LogEntry {
  cursor @0 :UInt64;
  # Increasing chunk position, starting at zero for the first workload output.

  output @1 :Output;
  # Workload pipe that produced these bytes.

  bytes @2 :Data;
  # Output bytes without text decoding or line splitting.

  timestampNanos @3 :UInt64;
  # Unix time in nanoseconds when the supervisor retained this chunk.
}

# Bounded log reply that lets the host resume reading without repeating chunks.
struct LogBatch {
  nextCursor @0 :UInt64;
  # Cursor to send in the next request after consuming this batch.

  truncated @1 :Bool;
  # Requested chunks were evicted before this read because the buffer filled.

  finished @2 :Bool;
  # Both workload pipes are closed and this batch reaches the end of the buffer.

  entries @3 :List(LogEntry);
  # Retained chunks in the order observed by the supervisor.

  endCursor @4 :UInt64;
  # First cursor beyond the output written when the guest read this batch.
}

# Exit result and bounded output from one noninteractive exec command.
struct ExecResult {
  exitCode @0 :Int32;
  # Command exit status, or 128 plus its terminating signal.

  timedOut @1 :Bool;
  # The deadline expired while waiting for the command or its output pipes.

  truncated @2 :Bool;
  # Output exceeded its retention limit or could not be completely drained.

  stdout @3 :Data;
  # Retained standard output bytes.

  stderr @4 :Data;
  # Retained standard error bytes.
}
