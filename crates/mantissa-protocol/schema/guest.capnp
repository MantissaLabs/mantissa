@0x9296bb4064285c8a;

# Guest control entry point available before any workload has been configured.
interface Guest {
  handshake @0 (expected :Identity)
      -> (actual :Identity, session :Session);
  # Grant a workload session only when the protocol, guest build, and boot match.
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

  exec @5 (command :List(Text), timeoutMillis :UInt32) -> (result :ExecResult);
  # Run noninteractive arguments with a deadline between 1ms and five minutes.
  # Terminate all exec descendants before returning, including detached children.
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
  # Numeric primary group ID. Supplementary groups are cleared before execution.

  networks @5 :List(Network);
  # Guest link addresses and MTUs that must be configured before workload start.

  dnsServers @6 :List(Text);
  # Numeric resolver addresses written to the workload's resolv.conf.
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
