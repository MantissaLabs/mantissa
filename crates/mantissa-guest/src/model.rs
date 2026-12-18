use std::net::IpAddr;

pub use crate::protocol::APPLICATION_DRIVE_ID;
pub(crate) const MAX_SECRET_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_CONFIGURATION_BYTES: usize = 2 * 1024 * 1024;

/// Protocol, guest build, and boot identity checked before workload control is granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub protocol: String,
    pub build: String,
    pub launch: String,
}

impl Identity {
    /// Combines the verified artifact build with the identity of this VM boot.
    /// Hosts use the selected artifact identity rather than their own build fingerprint.
    pub fn for_build(build: impl Into<String>, launch: String) -> Self {
        Self {
            protocol: crate::PROTOCOL.into(),
            build: build.into(),
            launch,
        }
    }
}

/// Address settings applied to a guest link identified by its assigned MAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub mac: [u8; 6],
    pub address: IpAddr,
    pub prefix: u8,
    pub mtu: u32,
}

/// A route uses the assigned MAC so Linux interface ordering cannot change its
/// destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub mac: [u8; 6],
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
}

/// Filesystem identities are checked against the block device before a mount is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filesystem {
    Ext4,
    Xfs,
}

/// Logical drive name, actual virtio serial, and filesystem UUID selected before guest
/// launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationDisk {
    pub drive_id: String,
    pub serial: String,
    pub filesystem_uuid: String,
}

/// A persistent filesystem is mounted only after its identity and access mode match the
/// request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockMount {
    pub drive_id: String,
    pub serial: String,
    pub filesystem: Filesystem,
    pub filesystem_uuid: String,
    pub target: String,
    pub read_only: bool,
    pub ownership: Option<MountOwnership>,
}

/// Metadata applied only to the filesystem root so a repeat launch keeps existing files intact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountOwnership {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// The application and all exec children share limits that leave the supervisor outside
/// their budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub processes: u32,
}

/// Sensitive contents are retained only in memory and projected from guest tmpfs before
/// start.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretFile {
    pub target: String,
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl std::fmt::Debug for SecretFile {
    /// Keeps secret contents out of diagnostics when reporting a rejected configuration.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("SecretFile")
            .field("target", &self.target)
            .field("bytes", &"[redacted]")
            .field("mode", &self.mode)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .finish()
    }
}

/// Immutable settings shared by the workload process and later exec commands.
#[derive(Clone, PartialEq, Eq)]
pub struct Configuration {
    pub command: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub directory: String,
    pub uid: u32,
    pub gid: u32,
    pub networks: Vec<Network>,
    pub dns_servers: Vec<IpAddr>,
    pub application: ApplicationDisk,
    pub mounts: Vec<BlockMount>,
    pub routes: Vec<Route>,
    pub groups: Vec<u32>,
    pub stop_signal: i32,
    pub limits: Limits,
    pub secrets: Vec<SecretFile>,
    pub sandbox: Option<mantissa_sandbox_policy::RuntimeSandboxPolicy>,
    pub gpu_count: u32,
    pub open_stdin: bool,
    pub tty: bool,
}

impl std::fmt::Debug for Configuration {
    /// Shows enough context for drive diagnostics without exposing any launch arguments or values.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Configuration")
            .field("environment", &"[redacted]")
            .field("application", &self.application)
            .field("mounts", &self.mounts)
            .field("networks", &self.networks)
            .finish_non_exhaustive()
    }
}

impl Configuration {
    /// Lets hosts reject invalid guest settings before allocating a VM, using the same
    /// validation that protects supervisor configuration over RPC.
    pub fn validate(&self) -> anyhow::Result<()> {
        crate::linux::validate(self)
    }
}

/// Workload lifecycle observed by the supervisor across host reconnects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    AwaitingConfiguration,
    Configured,
    Running,
    Stopping,
    Exited,
}

/// Retained workload status, including the process result after exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub phase: Phase,
    /// Zero before start, otherwise the workload PID retained after exit.
    pub pid: u32,
    /// Meaningful after exit, with signals represented as 128 plus their number.
    pub exit_code: i32,
}

/// Workload pipe from which the supervisor read a log chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    Stdout,
    Stderr,
}

/// Output chunk retained for reads by cursor across host reconnects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub cursor: u64,
    pub output: Output,
    pub bytes: Vec<u8>,
    /// Unix time in nanoseconds when the supervisor retained the chunk.
    pub timestamp_nanos: u64,
}

/// Maximum retained application log bytes in a single guest boot.
pub const MAX_LOG_BYTES: usize = 1024 * 1024;

/// Bounded output reply with the cursor needed to continue reading.
#[derive(Clone, Debug)]
pub struct LogBatch {
    pub next_cursor: u64,
    /// The end of the output available when the guest read this batch.
    pub end_cursor: u64,
    /// Requested output was evicted before this read.
    pub truncated: bool,
    /// Both pipes are closed and this batch reaches the end of the buffer.
    pub finished: bool,
    pub entries: Vec<LogEntry>,
}

/// Command result with bounded output and indicators of timeout or lost output.
#[derive(Clone, Debug)]
pub struct ExecResult {
    pub exit_code: i32,
    pub timed_out: bool,
    pub truncated: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Limits each interactive write or read independently of socket and pipe buffers.
pub const EXEC_STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Dimensions sent to a command that shares one terminal for stdout and stderr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalSize {
    pub width: u16,
    pub height: u16,
}

impl Default for TerminalSize {
    /// Gives a guest terminal a usable size before a client supplies dimensions.
    fn default() -> Self {
        Self {
            width: 80,
            height: 24,
        }
    }
}

impl TerminalSize {
    /// Rejects zero-sized terminals before applying dimensions or starting a child.
    pub(crate) fn validate(self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.width > 0 && self.height > 0,
            "terminal size must be nonzero"
        );

        Ok(())
    }
}

/// Stdio choices supplied with a command that uses the existing workload policy.
pub struct StreamExecRequest {
    pub command: Vec<String>,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub terminal: Option<TerminalSize>,
}

/// Identifies a separate pipe or the combined output of a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecOutput {
    Stdout,
    Stderr,
    Terminal,
}

/// Bounded output from one interactive command.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecChunk {
    pub output: ExecOutput,
    pub bytes: Vec<u8>,
}

/// Application or VMM counters read from one cgroup at a known time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub sampled_at_unix_ms: u64,
    pub cpu_usage_nanos: u64,
    pub memory_current_bytes: u64,
}
