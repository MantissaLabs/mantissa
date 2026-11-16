use std::net::IpAddr;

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

/// Immutable settings shared by the workload process and later exec commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub command: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub directory: String,
    pub uid: u32,
    pub gid: u32,
    pub networks: Vec<Network>,
    pub dns_servers: Vec<IpAddr>,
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

/// Bounded output reply with the cursor needed to continue reading.
#[derive(Clone, Debug)]
pub struct LogBatch {
    pub next_cursor: u64,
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
