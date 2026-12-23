use crate::resources::{parse_bytes, parse_cpu};
use crate::tasks::{TasksListOutput, TasksListState};
use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

/// Apply the same GPU requirements to every workload submitted from the CLI.
#[derive(Args, Debug)]
pub struct GpuArgs {
    /// Number of exclusive GPUs to reserve
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u32).range(1..))]
    gpu_count: Option<u32>,

    /// Required NVIDIA model on every device, for example H100
    #[arg(long, requires = "gpu_count", value_name = "MODEL", value_parser = parse_gpu_model)]
    gpu_model: Option<String>,

    /// Minimum memory on each GPU, for example 16GiB
    #[arg(long, requires = "gpu_count", value_name = "QUANTITY", value_parser = parse_bytes)]
    gpu_min_memory: Option<u64>,

    /// Minimum CUDA compute capability on each GPU, for example 9.0
    #[arg(long, requires = "gpu_count", value_name = "MAJOR.MINOR")]
    gpu_min_compute_capability: Option<mantissa_client::gpu::ComputeCapability>,
}

/// Reject invalid models before connecting to the daemon.
fn parse_gpu_model(value: &str) -> Result<String, String> {
    mantissa_client::gpu::validate_model(value)?;
    Ok(value.to_owned())
}

impl From<GpuArgs> for mantissa_client::gpu::GpuRequest {
    /// Leave unrequested capabilities unrestricted.
    fn from(args: GpuArgs) -> Self {
        Self {
            count: args.gpu_count.unwrap_or_default(),
            model: args.gpu_model.unwrap_or_default(),
            min_memory_bytes: args.gpu_min_memory.unwrap_or_default(),
            min_compute_capability: args.gpu_min_compute_capability.unwrap_or_default(),
        }
    }
}

/// Parses CLI durations used by maintenance commands, defaulting bare integers to seconds.
fn parse_cli_duration(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration must not be empty".to_string());
    }

    let (digits, unit) = if let Some(value) = trimmed.strip_suffix("ms") {
        (value, "ms")
    } else if let Some(value) = trimmed.strip_suffix('s') {
        (value, "s")
    } else if let Some(value) = trimmed.strip_suffix('m') {
        (value, "m")
    } else if let Some(value) = trimmed.strip_suffix('h') {
        (value, "h")
    } else {
        (trimmed, "s")
    };

    let value = digits
        .trim()
        .parse::<u64>()
        .map_err(|err| format!("invalid duration '{raw}': {err}"))?;

    match unit {
        "ms" => Ok(Duration::from_millis(value)),
        "s" => Ok(Duration::from_secs(value)),
        "m" => value
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration '{raw}' is too large")),
        "h" => value
            .checked_mul(60)
            .and_then(|minutes| minutes.checked_mul(60))
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration '{raw}' is too large")),
        _ => Err(format!("unsupported duration unit in '{raw}'")),
    }
}

/// Parses `docker logs`-style tail values (`all` or a non-negative integer).
fn parse_log_tail(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("tail must not be empty".to_string());
    }

    if trimmed.eq_ignore_ascii_case("all") {
        return Ok("all".to_string());
    }

    trimmed
        .parse::<u64>()
        .map(|_| trimmed.to_string())
        .map_err(|err| format!("invalid tail '{raw}': {err}"))
}

#[derive(Parser, Debug)]
#[command(
    name = "mantissa",
    version,
    author = "Mantissa Labs",
    about = "Distributed job orchestration and cluster management",
    subcommand_required = true,
    arg_required_else_help = true
)]
pub struct MantissaCli {
    /// Sets a custom config file
    #[arg(short = 'c', long = "config", value_name = "CONFIG")]
    pub config: Option<String>,

    /// Sets the listen address
    #[arg(
        short = 'l',
        long = "listen",
        value_name = "LISTEN-ADDRESS",
        default_value = "0.0.0.0:6578"
    )]
    pub listen: String,

    /// Sets the name of the machine
    #[arg(short = 'n', long = "name", value_name = "MACHINE-NAME")]
    pub name: Option<String>,

    /// Sets the level of verbosity (-v, -vv, -vvv)
    #[arg(short = 'v', action = ArgAction::Count)]
    pub verbosity: u8,

    #[command(subcommand)]
    pub cmd: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Initialize a single machine cluster
    Init(InitArgs),

    /// Get system information on a machine
    Info(InfoArgs),

    /// Join a node to an existing cluster
    Join(JoinArgs),

    /// Leave an existing cluster
    Leave(LeaveArgs),

    /// Show local Mantissa daemon status
    Status(DaemonStatusArgs),

    /// Shut down the local Mantissa daemon
    Shutdown(DaemonShutdownArgs),

    /// Read logs from the local Mantissa daemon
    Logs(DaemonLogsArgs),

    /// Nodes subcommands
    #[command(alias = "n", subcommand_required = true, arg_required_else_help = true)]
    Nodes {
        #[command(subcommand)]
        cmd: NodesCommand,
    },

    /// Clusters subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Clusters {
        #[command(subcommand)]
        cmd: ClustersCommand,
    },

    /// Token subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Token {
        #[command(subcommand)]
        cmd: TokenCommand,
    },

    /// REST API subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Rest {
        #[command(subcommand)]
        cmd: RestCommand,
    },

    /// Import images into the cluster registry
    Images {
        #[command(subcommand)]
        cmd: ImagesCommand,
    },

    /// Select the signed guest for new Firecracker workloads
    Guest {
        #[command(subcommand)]
        cmd: GuestCommand,
    },

    /// Administer the built-in OCI registry
    Registry {
        #[command(subcommand)]
        cmd: RegistryCommand,
    },

    /// Tasks subcommands
    #[command(alias = "t")]
    Tasks {
        #[command(subcommand)]
        cmd: TasksCommand,
    },

    /// Job scheduling subcommands
    #[command(alias = "j", subcommand_required = true, arg_required_else_help = true)]
    Jobs {
        #[command(subcommand)]
        cmd: JobsCommand,
    },

    /// Create and use temporary, isolated workspaces
    #[command(
        visible_alias = "sbx",
        subcommand_required = true,
        arg_required_else_help = true
    )]
    Sandboxes {
        #[command(subcommand)]
        cmd: SandboxesCommand,
    },

    /// Agent session scheduling subcommands
    #[command(alias = "a", subcommand_required = true, arg_required_else_help = true)]
    Agents {
        #[command(subcommand)]
        cmd: AgentsCommand,
    },

    /// Scheduler inspection subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Scheduler {
        #[command(subcommand)]
        cmd: SchedulerCommand,
    },

    /// Configuration inspection subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Config {
        #[command(subcommand)]
        cmd: ConfigCommand,
    },

    /// Service deployment subcommands
    #[command(
        alias = "svc",
        subcommand_required = true,
        arg_required_else_help = true
    )]
    Services {
        #[command(subcommand)]
        cmd: ServicesCommand,
    },

    /// Secrets management subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Secrets {
        #[command(subcommand)]
        cmd: SecretsCommand,
    },

    /// Network management subcommands
    #[command(
        alias = "net",
        subcommand_required = true,
        arg_required_else_help = true
    )]
    Networks {
        #[command(subcommand)]
        cmd: NetworksCommand,
    },

    /// Public ingress pool and endpoint subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Ingress {
        #[command(subcommand)]
        cmd: IngressCommand,
    },

    /// Volume management subcommands
    #[command(
        alias = "vol",
        subcommand_required = true,
        arg_required_else_help = true
    )]
    Volumes {
        #[command(subcommand)]
        cmd: VolumesCommand,
    },
}

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,

    /// Start Mantissa in the background and return after the local daemon is reachable
    #[arg(long = "detach", action = ArgAction::SetTrue, conflicts_with = "daemon_child")]
    pub detach: bool,

    /// Internal marker used by `mantissa init --detach` for the spawned daemon process
    #[arg(long = "daemon-child", action = ArgAction::SetTrue, hide = true)]
    pub daemon_child: bool,

    /// Publish this address to peers instead of inferring it from local routing
    #[arg(long = "advertise", value_name = "HOST:PORT")]
    pub advertise: Option<String>,

    /// Reset local identity in this state directory before starting
    #[arg(long = "reset-identity", action = ArgAction::SetTrue)]
    pub reset_identity: bool,

    /// Wait for current registry deletion records when starting from a state backup
    #[arg(long, action = ArgAction::SetTrue)]
    pub restore_registry: bool,

    /// State directory to initialize, defaults to Mantissa's root/user state directory
    #[arg(long = "state-dir", value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Log file used by detached daemon mode, defaults below the state directory
    #[arg(long = "log-file", value_name = "FILE", requires = "detach")]
    pub log_file: Option<PathBuf>,

    /// Maximum time to wait for a detached daemon to become locally reachable
    #[arg(
        long = "detach-timeout",
        value_name = "DURATION",
        default_value = "10s",
        value_parser = parse_cli_duration
    )]
    pub detach_timeout: Duration,

    /// Read the secret master key passphrase from an owner-protected file
    #[arg(
        long = "master-key-passphrase-file",
        value_name = "FILE",
        conflicts_with = "master_key_passphrase_fd"
    )]
    pub master_key_passphrase_file: Option<PathBuf>,

    /// Read the secret master key passphrase from an already-open file descriptor
    #[arg(
        long = "master-key-passphrase-fd",
        value_name = "FD",
        conflicts_with = "master_key_passphrase_file"
    )]
    pub master_key_passphrase_fd: Option<i32>,

    /// Serve the local REST API from this daemon process
    #[arg(long = "rest", action = ArgAction::SetTrue)]
    pub rest: bool,

    /// Bind address for the embedded REST API
    #[arg(long = "rest-addr", value_name = "ADDR", requires = "rest")]
    pub rest_addr: Option<SocketAddr>,

    /// PEM certificate chain used by the embedded REST TLS listener
    #[arg(long = "rest-tls-cert", value_name = "FILE", requires = "rest")]
    pub rest_tls_cert: Option<PathBuf>,

    /// PEM private key used by the embedded REST TLS listener
    #[arg(long = "rest-tls-key", value_name = "FILE", requires = "rest")]
    pub rest_tls_key: Option<PathBuf>,

    /// PEM client CA bundle used to require mTLS on the embedded REST listener
    #[arg(long = "rest-client-ca", value_name = "FILE", requires = "rest")]
    pub rest_client_ca: Option<PathBuf>,

    /// Allowed mTLS client certificate SHA-256 fingerprint, repeatable
    #[arg(
        long = "rest-client-cert-sha256",
        value_name = "SHA256",
        requires = "rest",
        action = ArgAction::Append
    )]
    pub rest_client_cert_sha256: Vec<String>,
}

#[derive(Args, Debug)]
pub struct DaemonStatusArgs {
    /// State directory whose daemon metadata should be inspected
    #[arg(long = "state-dir", value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct DaemonShutdownArgs {
    /// State directory whose daemon should be stopped
    #[arg(long = "state-dir", value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Kill the process if graceful shutdown does not finish before the timeout
    #[arg(long = "force", action = ArgAction::SetTrue)]
    pub force: bool,

    /// Maximum time to wait for graceful shutdown before returning or forcing
    #[arg(
        long = "timeout",
        value_name = "DURATION",
        default_value = "10s",
        value_parser = parse_cli_duration
    )]
    pub timeout: Duration,
}

#[derive(Args, Debug)]
pub struct DaemonLogsArgs {
    /// State directory whose daemon log metadata should be inspected
    #[arg(long = "state-dir", value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Read this daemon log file instead of the metadata/default path
    #[arg(long = "file", value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Number of lines to show from the end of the daemon log, or `all`
    #[arg(long = "tail", value_name = "N", default_value = "100", value_parser = parse_log_tail)]
    pub tail: String,

    /// Continue streaming appended daemon log lines
    #[arg(short = 'f', long = "follow", action = ArgAction::SetTrue)]
    pub follow: bool,
}

#[derive(Args, Debug)]
pub struct InfoArgs {
    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,
}

#[derive(Args, Debug)]
pub struct JoinArgs {
    /// Sets the anchor address to join the network of nodes
    #[arg(
        short = 'a',
        long = "anchor",
        value_name = "ANCHOR",
        default_value = "0.0.0.0:6578"
    )]
    pub anchor: String,

    /// Join token to authenticate with the remote anchor
    #[arg(long = "join-token", value_name = "TOKEN")]
    pub join_token: Option<String>,

    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,
}

#[derive(Args, Debug)]
pub struct LeaveArgs {
    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,
}

#[derive(Subcommand, Debug)]
pub enum NodesCommand {
    /// List nodes in a cluster
    #[command(alias = "ls")]
    List(NodesListArgs),

    /// Show detailed drain state for one node
    Status(NodesStatusArgs),

    /// Mark one node unschedulable for maintenance
    Drain(NodesDrainArgs),

    /// Evicts a node or one stale peer identity from the cluster
    Evict(NodesEvictArgs),

    /// Clear maintenance fencing for one node
    Resume(NodesResumeArgs),

    /// Apply or remove operator-managed labels on one node
    Labels(NodesLabelsArgs),
}

#[derive(Subcommand, Debug)]
pub enum ClustersCommand {
    /// List known clusters and their node counts
    #[command(alias = "ls")]
    List,

    /// Set or update a friendly name for one cluster lineage
    Name(ClusterNameArgs),

    /// Merge one or more existing clusters together
    Merge(MergeArgs),

    /// Split an existing cluster into multiple sub-clusters
    Split(SplitArgs),
}

#[derive(Args, Debug)]
pub struct NodesListArgs {
    /// The cluster to list nodes from
    #[arg(index = 1)]
    pub cluster: Option<String>,
}

#[derive(Args, Debug)]
pub struct NodesStatusArgs {
    /// Identifier of the node to inspect
    #[arg(index = 1, value_name = "NODE-ID")]
    pub node_id: Uuid,
}

#[derive(Args, Debug)]
pub struct NodesDrainArgs {
    /// Identifier of the node to drain
    #[arg(index = 1, value_name = "NODE-ID")]
    pub node_id: Uuid,

    /// Optional operator-supplied maintenance reason
    #[arg(long = "reason", value_name = "TEXT")]
    pub reason: Option<String>,

    /// Override task terminationGracePeriod while this node is draining
    #[arg(
        long = "task-stop-timeout",
        value_name = "DURATION",
        value_parser = parse_cli_duration
    )]
    pub task_stop_timeout: Option<Duration>,

    /// Maximum time to wait for the node to finish draining
    #[arg(
        long = "timeout",
        value_name = "DURATION",
        default_value = "10m",
        value_parser = parse_cli_duration
    )]
    pub timeout: Duration,

    /// Return after fencing the node instead of waiting for full drain completion
    #[arg(long = "no-wait", action = ArgAction::SetTrue)]
    pub no_wait: bool,
}

#[derive(Args, Debug)]
pub struct NodesResumeArgs {
    /// Identifier of the node to resume
    #[arg(index = 1, value_name = "NODE-ID")]
    pub node_id: Uuid,
}

#[derive(Args, Debug)]
pub struct NodesEvictArgs {
    /// Identifier of the stale node identity to retire
    #[arg(index = 1, value_name = "NODE-ID")]
    pub node_id: Uuid,
}

#[derive(Args, Debug)]
pub struct NodesLabelsArgs {
    /// Identifier of the node to label
    #[arg(index = 1, value_name = "NODE-ID")]
    pub node_id: Uuid,

    /// Label assignment in `key=value` form (repeat flag to set multiple labels)
    #[arg(long = "label", value_name = "KEY=VALUE", action = ArgAction::Append)]
    pub labels: Vec<String>,

    /// Label key to remove (repeat flag to remove multiple labels)
    #[arg(long = "remove", value_name = "KEY", action = ArgAction::Append)]
    pub remove: Vec<String>,

    /// Replace the full label set instead of patching the existing one
    #[arg(long = "replace", action = ArgAction::SetTrue)]
    pub replace: bool,
}

#[derive(Subcommand, Debug)]
pub enum TokenCommand {
    /// Shows the join token on this node
    Show,
    /// Rotates the token on the node
    Rotate,
}

#[derive(clap::Subcommand, Debug)]
pub enum ImagesCommand {
    /// List published images in the cluster registry
    List {
        /// Show only tags in this repository
        repository: Option<String>,
    },

    /// Import an OCI archive, layout directory, or upstream image reference
    Import {
        /// Local path or upstream OCI reference
        source: std::path::PathBuf,

        /// Cluster repository and version, such as examples/busybox:1.37.0
        #[arg(long = "as", value_name = "REPOSITORY:VERSION")]
        destination: String,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum GuestCommand {
    /// Verify and select a signed guest release
    Install {
        /// Version, local OCI archive, or OCI reference pinned by digest
        source: std::path::PathBuf,

        /// Public verification key to approve for this release
        #[arg(long)]
        verify_with: Option<std::path::PathBuf>,

        /// Select the release only when the cluster has no guest
        #[arg(long)]
        if_unset: bool,
    },

    /// Show the guest selected for new Firecracker workloads
    Status,
}

#[derive(clap::Subcommand, Debug)]
pub enum RegistryCommand {
    /// Manage scoped credentials for Docker and other OCI clients
    Token {
        #[command(subcommand)]
        cmd: RegistryTokenCommand,
    },
    /// Check which retiring image digests are still needed by saved workloads or guests
    CheckRetirement {
        /// Retiring images in repository@digest form
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Permanently delete retired image digests after checking saved references
    ReclaimRetired {
        /// Retiring images in repository@digest form
        #[arg(required = true)]
        images: Vec<String>,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum RegistryTokenCommand {
    /// Create a grant and print its login secret once
    Create {
        /// Exact repository name. Repeat to allow more than one repository
        #[arg(long, required = true)]
        repository: Vec<String>,
        /// Allowed action. Repeat to allow more than one action
        #[arg(long, value_enum, required = true)]
        action: Vec<RegistryTokenAction>,
        /// Grant lifetime in seconds
        #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u64).range(1..))]
        expires_in: u64,
    },
    /// List grant IDs, permissions and expiry
    List,
    /// Revoke a grant and its outstanding access tokens
    Revoke { id: uuid::Uuid },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum RegistryTokenAction {
    Pull,
    Push,
    Delete,
}

#[derive(Subcommand, Debug)]
pub enum RestCommand {
    /// REST token subcommands
    #[command(subcommand_required = true, arg_required_else_help = true)]
    Token {
        #[command(subcommand)]
        cmd: RestTokenCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum RestTokenCommand {
    /// Shows the local REST bearer token
    Show,
    /// Rotates the local REST bearer token
    Rotate,
}

#[derive(Subcommand, Debug)]
pub enum TasksCommand {
    /// List tasks in a cluster
    #[command(alias = "ls")]
    List(TasksListArgs),

    /// Show one task's configuration, placement, and lifecycle diagnostics
    Inspect(TasksInspectArgs),

    /// Stream logs for a task
    Logs(TasksLogsArgs),

    /// Attach to a task's live stdio stream.
    ///
    /// Use the detach sequence (`ctrl-p,ctrl-q` by default) to leave the task running.
    /// `ctrl-]` also detaches locally as a fallback when the default sequence is swallowed by
    /// the terminal.
    /// If the task entrypoint is a shell, typing `exit` terminates that shell and the task,
    /// matching Docker attach semantics.
    Attach(TasksAttachArgs),

    /// Execute one command inside a running task runtime instance.
    ///
    /// Use `--tty` for interactive shells. When stdin is attached to a TTY, the Docker default
    /// detach sequence (`ctrl-p,ctrl-q`) leaves the exec process running and returns locally.
    /// `ctrl-]` also detaches locally as a fallback when the default sequence is swallowed by
    /// the terminal.
    Exec(TasksExecArgs),

    /// Start a task
    #[command(alias = "run")]
    Start(Box<TasksStartArgs>),

    /// Stop a task
    Stop(TasksStopArgs),
}

#[derive(Subcommand, Debug)]
pub enum JobsCommand {
    /// List submitted first-class jobs
    #[command(alias = "ls")]
    List,

    /// Stream logs for the active or last known workload attempt of a job
    Logs(JobsLogsArgs),

    /// Inspect one first-class job
    Inspect(JobsInspectArgs),

    /// Wait until one first-class job reaches a terminal state
    Wait(JobsWaitArgs),

    /// Submit one finite job
    Run(Box<JobsRunArgs>),

    /// Request cancellation for one first-class job
    Cancel(JobsCancelArgs),

    /// Delete one terminal first-class job
    #[command(alias = "rm")]
    Delete(JobsDeleteArgs),
}

#[derive(Subcommand, Debug)]
pub enum SandboxesCommand {
    /// Reserve a workspace and print its UUID
    Create {
        #[arg(long)]
        image: String,
        #[arg(long, value_parser = ["oci", "microvm"])]
        execution_platform: String,
        #[arg(long = "cpu", value_parser = parse_cpu)]
        cpu_millis: u64,
        /// Memory in whole MiB, for example 512MiB
        #[arg(long = "memory", value_parser = parse_bytes)]
        memory_bytes: u64,
        #[command(flatten)]
        gpu: GpuArgs,
        /// Total lifetime including image pull and startup
        #[arg(long, default_value = "15m", value_parser = parse_cli_duration)]
        timeout: Duration,
        /// Recover a previous submission on this daemon
        #[arg(long)]
        request_id: Option<Uuid>,
        /// Wait until the worker accepts commands
        #[arg(long)]
        wait: bool,
    },
    /// List sandboxes visible on this node
    #[command(alias = "ls")]
    List,
    /// Ask the worker for the current state
    Inspect { id: Uuid },
    /// Open an interactive /bin/sh in the sandbox's private /tmp
    Shell { id: Uuid },
    /// Run a command in the sandbox's private /tmp
    Exec {
        id: Uuid,
        /// Allocate a terminal and combine stdout and stderr
        #[arg(short = 't', long)]
        tty: bool,
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Stop the sandbox and discard its files
    Terminate { id: Uuid },
}

#[derive(Subcommand, Debug)]
pub enum AgentsCommand {
    /// List first-class agent sessions
    #[command(alias = "ls")]
    List,

    /// Inspect one first-class agent session
    Inspect(AgentsInspectArgs),

    /// Wait until one first-class agent session becomes idle or terminal
    Wait(AgentsWaitArgs),

    /// Stream logs for the active or last known workload run of one agent session
    Logs(AgentsLogsArgs),

    /// Submit one durable agent session from raw CLI flags
    Submit(Box<AgentsSubmitArgs>),

    /// Submit one durable agent session from a manifest
    Run(AgentsRunArgs),

    /// List first-class agent runs
    Runs(AgentsRunsArgs),

    /// Queue one user input on an existing session
    Input(AgentsInputArgs),

    /// Publish the saved private filesystem, including files left by the agent
    Snapshot(AgentsSnapshotArgs),

    /// Request cancellation for the active or queued run of one agent session
    Cancel(AgentsCancelArgs),

    /// Close one durable agent session and reject future input
    Close(AgentsCloseArgs),

    /// Delete one previously closed agent session
    #[command(alias = "rm")]
    Delete(AgentsDeleteArgs),
}

#[derive(Args, Debug)]
pub struct TasksListArgs {
    /// The cluster to list tasks for
    #[arg(index = 1)]
    pub cluster: Option<String>,

    /// Output format (`table` is compact, `wide` includes command and created timestamp)
    #[arg(
        short = 'o',
        long = "output",
        value_enum,
        default_value_t = TasksListOutputOpt::Table,
        value_name = "FORMAT"
    )]
    pub output: TasksListOutputOpt,

    /// Disable compact truncation for long columns
    #[arg(long = "no-trunc", action = ArgAction::SetTrue)]
    pub no_trunc: bool,

    /// Filter tasks by lifecycle state (repeat flag to combine)
    #[arg(
        long = "state",
        value_enum,
        action = ArgAction::Append,
        value_name = "STATE"
    )]
    pub states: Vec<TasksListStateOpt>,
}

#[derive(Args, Debug)]
pub struct TasksInspectArgs {
    /// Task UUID, exact name, or unique UUID prefix
    #[arg(index = 1, value_name = "TASK")]
    pub task: String,

    /// Include unused settings, exact resource values, and internal lifecycle counters
    #[arg(long)]
    pub details: bool,
}

#[derive(Args, Debug)]
pub struct TasksStartArgs {
    /// Friendly name for the task
    #[arg(index = 1, value_name = "NAME")]
    pub name: String,

    /// OCI image to run
    #[arg(short = 'i', long = "image", value_name = "IMAGE")]
    pub image: String,

    /// Execution platform, defaults to oci
    #[arg(long, value_parser = ["oci", "microvm"])]
    pub execution_platform: Option<String>,

    /// Isolation mode, defaults to standard
    #[arg(long, value_parser = ["standard", "sandboxed"])]
    pub isolation_mode: Option<String>,

    /// Named isolation profile advertised by the hosting node
    #[arg(long)]
    pub isolation_profile: Option<String>,

    /// File containing the RON sandbox policy required for sandboxed isolation
    #[arg(long, value_name = "FILE")]
    pub sandbox_policy: Option<std::path::PathBuf>,

    /// Secret containing inline registry credentials for image pulls
    #[arg(long = "registry-auth", value_name = "SECRET")]
    pub registry_auth: Option<String>,

    /// Command arguments for the task runtime instance (repeat flag to add arguments)
    #[arg(short = 'c', long = "command", value_name = "ARG", action = ArgAction::Append)]
    pub command: Vec<String>,

    /// CPU requested in cores (0.5, 2) or millicores (500m)
    #[arg(long = "cpu", value_name = "QUANTITY", default_value = "1", value_parser = parse_cpu)]
    pub cpu_millis: u64,

    /// Memory requested in bytes or with a unit (512MiB, 1GiB, 500MB)
    #[arg(
        long = "memory",
        value_name = "QUANTITY",
        value_parser = parse_bytes,
        default_value = "512MiB"
    )]
    pub memory_bytes: u64,

    #[command(flatten)]
    pub gpu: GpuArgs,

    /// Named volume mount in SOURCE:TARGET[:ro|rw] form (repeat flag to add multiple mounts)
    #[arg(long = "volume", value_name = "MOUNT", action = ArgAction::Append)]
    pub volumes: Vec<String>,
}

#[derive(Args, Debug)]
pub struct JobsRunArgs {
    /// Path to one job manifest in RON format
    #[arg(
        short = 'f',
        long = "file",
        value_name = "PATH",
        conflicts_with = "GpuArgs"
    )]
    pub manifest: Option<PathBuf>,

    /// Friendly name for the job
    #[arg(
        index = 1,
        value_name = "NAME",
        required_unless_present = "manifest",
        conflicts_with = "manifest"
    )]
    pub name: Option<String>,

    /// Container image to run
    #[arg(
        short = 'i',
        long = "image",
        value_name = "IMAGE",
        required_unless_present = "manifest",
        conflicts_with = "manifest"
    )]
    pub image: Option<String>,

    /// Secret containing inline registry credentials for image pulls
    #[arg(
        long = "registry-auth",
        value_name = "SECRET",
        conflicts_with = "manifest"
    )]
    pub registry_auth: Option<String>,

    /// Command arguments for the job workload (repeat flag to add arguments)
    #[arg(
        short = 'c',
        long = "command",
        value_name = "ARG",
        action = ArgAction::Append,
        conflicts_with = "manifest"
    )]
    pub command: Vec<String>,

    /// Allocate a TTY for the job workload entrypoint
    #[arg(long = "tty", action = ArgAction::SetTrue, conflicts_with = "manifest")]
    pub tty: bool,

    /// CPU requested in cores (0.5, 2) or millicores (500m)
    #[arg(long = "cpu", value_name = "QUANTITY", value_parser = parse_cpu, conflicts_with = "manifest")]
    pub cpu_millis: Option<u64>,

    /// Memory requested in bytes or with a unit (512MiB, 1GiB, 500MB)
    #[arg(
        long = "memory",
        value_name = "QUANTITY",
        value_parser = parse_bytes,
        conflicts_with = "manifest"
    )]
    pub memory_bytes: Option<u64>,

    #[command(flatten)]
    pub gpu: GpuArgs,

    /// Maximum number of retries after the initial attempt fails
    #[arg(
        long = "max-retries",
        value_name = "COUNT",
        conflicts_with = "manifest"
    )]
    pub max_retries: Option<u32>,

    /// Backoff delay before the next retry attempt in seconds
    #[arg(
        long = "retry-backoff-secs",
        value_name = "SECS",
        conflicts_with = "manifest"
    )]
    pub retry_backoff_secs: Option<u32>,

    /// Execution platform requested for job attempts (`oci` or `microvm`)
    #[arg(
        long = "execution-platform",
        value_name = "PLATFORM",
        default_value = "oci",
        conflicts_with = "manifest"
    )]
    pub execution_platform: String,

    /// Isolation contract requested for job attempts (`standard` or `sandboxed`)
    #[arg(
        long = "isolation-mode",
        value_name = "MODE",
        default_value = "standard",
        conflicts_with = "manifest"
    )]
    pub isolation_mode: String,

    /// Optional isolation profile requested for the job runtime
    #[arg(
        long = "isolation-profile",
        value_name = "PROFILE",
        conflicts_with = "manifest"
    )]
    pub isolation_profile: Option<String>,

    /// File containing the RON sandbox policy required for sandboxed isolation
    #[arg(long, value_name = "FILE", conflicts_with = "manifest")]
    pub sandbox_policy: Option<PathBuf>,

    /// Named volume mount in SOURCE:TARGET[:ro|rw] form (repeat flag to add multiple mounts)
    #[arg(
        long = "volume",
        value_name = "MOUNT",
        action = ArgAction::Append,
        conflicts_with = "manifest"
    )]
    pub volumes: Vec<String>,
}

#[derive(Args, Debug)]
pub struct JobsInspectArgs {
    /// Durable UUID of the job to inspect
    #[arg(index = 1, value_name = "JOB_ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct JobsLogsArgs {
    /// Durable UUID of the job to stream logs for
    #[arg(index = 1, value_name = "JOB_ID")]
    pub id: String,

    /// Follow the log stream until the selected workload attempt exits
    #[arg(short = 'f', long = "follow", action = ArgAction::SetTrue)]
    pub follow: bool,

    /// Number of lines to show from the end of the log, or `all`
    #[arg(
        short = 'n',
        long = "tail",
        value_name = "LINES",
        default_value = "all",
        value_parser = parse_log_tail
    )]
    pub tail: String,

    /// Include stdout log frames
    #[arg(long = "stdout", action = ArgAction::SetTrue)]
    pub stdout: bool,

    /// Include stderr log frames
    #[arg(long = "stderr", action = ArgAction::SetTrue)]
    pub stderr: bool,

    /// Prefix log lines with timestamps when the runtime provides them
    #[arg(long = "timestamps", action = ArgAction::SetTrue)]
    pub timestamps: bool,
}

#[derive(Args, Debug)]
pub struct JobsWaitArgs {
    /// Durable UUID of the job to wait for
    #[arg(index = 1, value_name = "JOB_ID")]
    pub id: String,

    /// Optional maximum time to wait before returning an error
    #[arg(
        long = "timeout",
        value_name = "DURATION",
        value_parser = parse_cli_duration
    )]
    pub timeout: Option<Duration>,
}

#[derive(Args, Debug)]
pub struct JobsCancelArgs {
    /// Durable UUID of the job to cancel
    #[arg(index = 1, value_name = "JOB_ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct JobsDeleteArgs {
    /// Durable UUID of the terminal job to delete
    #[arg(index = 1, value_name = "JOB_ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct AgentsRunArgs {
    /// Session ID to reuse if the submission reply is lost
    #[arg(long)]
    pub session_id: Option<Uuid>,

    /// Identify the same run across retries and waits
    #[arg(long)]
    pub run_id: Option<Uuid>,

    /// Path to one agent manifest in RON format
    #[arg(short = 'f', long = "file", value_name = "PATH")]
    pub manifest: PathBuf,
}

#[derive(Args, Debug)]
pub struct AgentsInspectArgs {
    /// Durable UUID of the agent session to inspect
    #[arg(index = 1, value_name = "SESSION_ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct AgentsWaitArgs {
    /// Identify the same run across retries and waits
    #[arg(long)]
    pub run_id: Option<Uuid>,

    /// Durable UUID of the agent session to wait for
    #[arg(index = 1, value_name = "SESSION_ID")]
    pub id: String,

    /// Optional maximum time to wait before returning an error
    #[arg(
        long = "timeout",
        value_name = "DURATION",
        value_parser = parse_cli_duration
    )]
    pub timeout: Option<Duration>,
}

#[derive(Args, Debug)]
pub struct AgentsLogsArgs {
    /// Durable UUID of the agent session to stream logs for
    #[arg(index = 1, value_name = "SESSION_ID")]
    pub id: String,

    /// Follow the log stream until the selected workload attempt exits
    #[arg(short = 'f', long = "follow", action = ArgAction::SetTrue)]
    pub follow: bool,

    /// Number of lines to show from the end of the log, or `all`
    #[arg(
        short = 'n',
        long = "tail",
        value_name = "LINES",
        default_value = "all",
        value_parser = parse_log_tail
    )]
    pub tail: String,

    /// Include stdout log frames
    #[arg(long = "stdout", action = ArgAction::SetTrue)]
    pub stdout: bool,

    /// Include stderr log frames
    #[arg(long = "stderr", action = ArgAction::SetTrue)]
    pub stderr: bool,

    /// Prefix log lines with timestamps when the runtime provides them
    #[arg(long = "timestamps", action = ArgAction::SetTrue)]
    pub timestamps: bool,
}

#[derive(Args, Debug)]
pub struct AgentsSubmitArgs {
    /// Session ID to reuse if the submission reply is lost
    #[arg(long)]
    pub session_id: Option<Uuid>,

    /// Identify the same run across retries and waits
    #[arg(long)]
    pub run_id: Option<Uuid>,

    /// Keep a private filesystem for one run or the entire Firecracker session
    #[arg(long, default_value = "run")]
    pub filesystem_lifetime: mantissa_client::agents::FilesystemLifetime,

    /// Friendly name for the agent session
    #[arg(index = 1, value_name = "NAME")]
    pub name: String,

    /// Runtime image to run for each agent turn
    #[arg(short = 'i', long = "image", value_name = "IMAGE")]
    pub image: String,

    /// Secret containing inline registry credentials for image pulls
    #[arg(long = "registry-auth", value_name = "SECRET")]
    pub registry_auth: Option<String>,

    /// Command arguments for the run entrypoint (repeat flag to add arguments)
    #[arg(short = 'c', long = "command", value_name = "ARG", action = ArgAction::Append)]
    pub command: Vec<String>,

    /// Allocate a TTY for the run entrypoint
    #[arg(long = "tty", action = ArgAction::SetTrue)]
    pub tty: bool,

    /// CPU requested in cores (0.5, 2) or millicores (500m)
    #[arg(long = "cpu", value_name = "QUANTITY", default_value = "1", value_parser = parse_cpu)]
    pub cpu_millis: u64,

    /// Memory requested in bytes or with a unit (512MiB, 1GiB, 500MB)
    #[arg(
        long = "memory",
        value_name = "QUANTITY",
        value_parser = parse_bytes,
        default_value = "512MiB"
    )]
    pub memory_bytes: u64,

    #[command(flatten)]
    pub gpu: GpuArgs,

    /// Execution platform requested for agent runs (`oci` or `microvm`)
    #[arg(
        long = "execution-platform",
        value_name = "PLATFORM",
        default_value = "oci"
    )]
    pub execution_platform: String,

    /// Isolation contract requested for agent runs (`standard` or `sandboxed`)
    #[arg(
        long = "isolation-mode",
        value_name = "MODE",
        default_value = "sandboxed"
    )]
    pub isolation_mode: String,

    /// Optional isolation profile requested for the run runtime
    #[arg(long = "isolation-profile", value_name = "PROFILE")]
    pub isolation_profile: Option<String>,

    /// Optional initial input queued for the first run
    #[arg(long = "input", value_name = "TEXT")]
    pub input: Option<String>,

    /// Named volume mount in SOURCE:TARGET[:ro|rw] form (repeat flag to add multiple mounts)
    #[arg(long = "volume", value_name = "MOUNT", action = ArgAction::Append)]
    pub volumes: Vec<String>,

    /// Optional workspace mount in SOURCE:TARGET[:ro|rw] form
    #[arg(long = "workspace", value_name = "MOUNT")]
    pub workspace: Option<String>,

    /// Preferred working directory inside each run
    #[arg(long = "workdir", value_name = "PATH")]
    pub workdir: Option<String>,

    /// Persist the workspace volume across runs
    #[arg(long = "workspace-persistent", action = ArgAction::SetTrue)]
    pub workspace_persistent: bool,

    /// Explicitly allow one tool identifier (repeat flag to allow multiple tools)
    #[arg(long = "allow-tool", value_name = "TOOL", action = ArgAction::Append)]
    pub allowed_tools: Vec<String>,

    /// Allow outbound network access inside agent runs
    #[arg(long = "allow-network", action = ArgAction::SetTrue)]
    pub allow_network: bool,

    /// Allow pseudo-terminal allocation for agent tools
    #[arg(long = "allow-pty", action = ArgAction::SetTrue)]
    pub allow_pty: bool,

    /// Allow filesystem writes initiated by agent tools
    #[arg(long = "allow-write", action = ArgAction::SetTrue)]
    pub allow_write: bool,

    /// Enable checkpointing for the session
    #[arg(long = "checkpoint", action = ArgAction::SetTrue)]
    pub checkpoint_enabled: bool,

    /// Optional checkpoint interval in seconds
    #[arg(long = "checkpoint-interval-secs", value_name = "SECS")]
    pub checkpoint_interval_secs: Option<u32>,

    /// Optional checkpoint mount in SOURCE:TARGET[:ro|rw] form
    #[arg(long = "checkpoint-mount", value_name = "MOUNT")]
    pub checkpoint_mount: Option<String>,

    /// Allow the controller to continue without explicit user input between runs
    #[arg(long = "auto-continue", action = ArgAction::SetTrue)]
    pub auto_continue: bool,

    /// Upper bound for autonomous turns inside one run
    #[arg(long = "max-turns-per-run", value_name = "COUNT", default_value = "1")]
    pub max_turns_per_run: u16,

    /// Optional idle timeout before a run should yield control
    #[arg(
        long = "idle-timeout",
        value_name = "DURATION",
        value_parser = parse_cli_duration
    )]
    pub idle_timeout: Option<Duration>,
}

#[derive(Args, Debug)]
pub struct AgentsRunsArgs {
    /// Optional session identifier used to filter the run listing
    #[arg(index = 1, value_name = "SESSION-ID")]
    pub session_id: Option<Uuid>,
}

#[derive(Args, Debug)]
pub struct AgentsInputArgs {
    /// Identify the same run across retries and waits
    #[arg(long)]
    pub run_id: Option<Uuid>,

    /// Accept input only at this idle session version
    #[arg(long)]
    pub expected_version: Option<u64>,

    /// Identifier of the session to receive this input
    #[arg(index = 1, value_name = "SESSION-ID")]
    pub session_id: Uuid,

    /// Input text to queue on the session
    #[arg(index = 2, value_name = "TEXT")]
    pub input: String,
}

#[derive(Args, Debug)]
pub struct AgentsSnapshotArgs {
    /// Session whose verified disk is on this node
    #[arg(value_name = "SESSION-ID")]
    pub session_id: Uuid,

    /// Publish this exact save. Defaults to the session's saved run
    #[arg(long)]
    pub run_id: Option<Uuid>,

    /// Repository and tag, for example snapshots/review:dev-v1
    #[arg(long, value_name = "REPOSITORY:TAG")]
    pub name: Option<String>,
}

#[derive(Args, Debug)]
pub struct AgentsCancelArgs {
    /// Identifier of the session to cancel
    #[arg(index = 1, value_name = "SESSION-ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct AgentsCloseArgs {
    /// Identifier of the session to close
    #[arg(index = 1, value_name = "SESSION-ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct AgentsDeleteArgs {
    /// Identifier of the session to delete
    #[arg(index = 1, value_name = "SESSION-ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct TasksLogsArgs {
    /// Task ID or unique prefix to stream logs for
    #[arg(index = 1, value_name = "ID")]
    pub id: String,

    /// Follow the log stream until the task exits or the runtime stream closes
    #[arg(short = 'f', long = "follow", action = ArgAction::SetTrue)]
    pub follow: bool,

    /// Number of lines to show from the end of the log, or `all`
    #[arg(
        short = 'n',
        long = "tail",
        value_name = "LINES",
        default_value = "all",
        value_parser = parse_log_tail
    )]
    pub tail: String,

    /// Include stdout log frames
    #[arg(long = "stdout", action = ArgAction::SetTrue)]
    pub stdout: bool,

    /// Include stderr log frames
    #[arg(long = "stderr", action = ArgAction::SetTrue)]
    pub stderr: bool,

    /// Prefix each log line with its timestamp when supported by the runtime
    #[arg(long = "timestamps", action = ArgAction::SetTrue)]
    pub timestamps: bool,
}

#[derive(Args, Debug)]
pub struct TasksAttachArgs {
    /// Task ID or unique prefix to attach to
    #[arg(index = 1, value_name = "ID")]
    pub id: String,

    /// Replay buffered output before streaming live stdio
    #[arg(long = "logs", action = ArgAction::SetTrue)]
    pub logs: bool,

    /// Disable stdin forwarding to the attached task
    #[arg(long = "no-stdin", action = ArgAction::SetTrue)]
    pub no_stdin: bool,

    /// Disable live streaming after any buffered output has been replayed
    #[arg(long = "no-stream", action = ArgAction::SetTrue)]
    pub no_stream: bool,

    /// Include stdout frames
    #[arg(long = "stdout", action = ArgAction::SetTrue)]
    pub stdout: bool,

    /// Include stderr frames
    #[arg(long = "stderr", action = ArgAction::SetTrue)]
    pub stderr: bool,

    /// Override runtime detach keys using Docker-style key syntax (default `ctrl-p,ctrl-q`)
    ///
    /// The built-in local fallback `ctrl-]` is only active when using the default detach keys.
    #[arg(long = "detach-keys", value_name = "KEYS")]
    pub detach_keys: Option<String>,
}

#[derive(Args, Debug)]
pub struct TasksExecArgs {
    /// Task ID or unique prefix to execute inside
    #[arg(index = 1, value_name = "ID")]
    pub id: String,

    #[command(flatten)]
    pub options: ExecOptionsArgs,
}

/// Shares command and terminal flags between task and service execution.
#[derive(Args, Debug)]
pub struct ExecOptionsArgs {
    /// Disable stdin forwarding to the exec session
    #[arg(long = "no-stdin", action = ArgAction::SetTrue)]
    pub no_stdin: bool,

    /// Allocate a pseudo-terminal for the exec session
    #[arg(short = 't', long = "tty", action = ArgAction::SetTrue)]
    pub tty: bool,

    /// Include stdout frames
    #[arg(long = "stdout", action = ArgAction::SetTrue)]
    pub stdout: bool,

    /// Include stderr frames
    #[arg(long = "stderr", action = ArgAction::SetTrue)]
    pub stderr: bool,

    /// Override runtime detach keys using Docker-style key syntax
    #[arg(long = "detach-keys", value_name = "KEYS")]
    pub detach_keys: Option<String>,

    /// Command and arguments to execute inside the running task
    #[arg(
        index = 2,
        required = true,
        num_args = 1..,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<String>,
}

impl<'a> From<&'a ExecOptionsArgs> for crate::tasks::TaskExecOptions<'a> {
    /// Keeps service execution consistent with the existing task terminal behavior.
    fn from(args: &'a ExecOptionsArgs) -> Self {
        Self {
            command: &args.command,
            stdin: !args.no_stdin,
            stdout: args.stdout,
            stderr: args.stderr,
            tty: args.tty,
            detach_keys: args.detach_keys.as_deref(),
        }
    }
}

#[derive(Args, Debug)]
pub struct TasksStopArgs {
    /// Task ID or unique prefix to stop
    #[arg(index = 1, value_name = "ID")]
    pub id: String,
}

/// CLI representation of task lifecycle states.
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum TasksListStateOpt {
    Pending,
    Creating,
    Running,
    Paused,
    Stopping,
    Stopped,
    Failed,
    Exited,
    Unknown,
}

/// CLI representation of the `tasks list` output presets.
#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum TasksListOutputOpt {
    Table,
    Wide,
}

impl From<TasksListOutputOpt> for TasksListOutput {
    fn from(value: TasksListOutputOpt) -> Self {
        match value {
            TasksListOutputOpt::Table => TasksListOutput::Table,
            TasksListOutputOpt::Wide => TasksListOutput::Wide,
        }
    }
}

impl From<TasksListStateOpt> for TasksListState {
    fn from(value: TasksListStateOpt) -> Self {
        match value {
            TasksListStateOpt::Pending => TasksListState::Pending,
            TasksListStateOpt::Creating => TasksListState::Creating,
            TasksListStateOpt::Running => TasksListState::Running,
            TasksListStateOpt::Paused => TasksListState::Paused,
            TasksListStateOpt::Stopping => TasksListState::Stopping,
            TasksListStateOpt::Stopped => TasksListState::Stopped,
            TasksListStateOpt::Failed => TasksListState::Failed,
            TasksListStateOpt::Exited => TasksListState::Exited,
            TasksListStateOpt::Unknown => TasksListState::Unknown,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum SchedulerCommand {
    /// Show slot usage for a node
    #[command(alias = "ls")]
    Slots(SchedulerSlotsArgs),
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// Show the currently loaded configuration.
    Show,
    /// Validate the resolved configuration and exit.
    Validate,
    /// Print the config file path being used (if any).
    Path,
}

#[derive(Args, Debug)]
pub struct SchedulerSlotsArgs {
    /// Optional peer ID (UUID). Defaults to the local node when omitted.
    #[arg(index = 1, value_name = "PEER-ID")]
    pub peer_id: Option<String>,

    /// Include per-slot details
    #[arg(long = "details", action = ArgAction::SetTrue)]
    pub details: bool,
}

#[derive(Subcommand, Debug)]
pub enum ServicesCommand {
    /// Deploy a service manifest from a RON description
    #[command(alias = "apply")]
    Run(ServicesRunArgs),

    /// List desired services and their configuration
    #[command(alias = "ls")]
    List(ServicesListArgs),

    /// Show service configuration, rollout diagnostics, and task progress
    Inspect(ServicesInspectArgs),

    /// List a service's tasks, including retained stopped and failed tasks
    Tasks(ServicesTasksArgs),

    /// Read logs from the tasks present when the command starts
    ///
    /// Run the command again to include tasks created by scaling or rollouts.
    Logs(ServicesLogsArgs),

    /// Execute a command inside one running service task
    ///
    /// Prefers the newest running generation, then the lowest replica number.
    /// Prints the selected task to stderr and does not retry on another task.
    Exec(ServicesExecArgs),

    /// Inspect rollout progress and failure details for one service
    Rollout {
        #[command(subcommand)]
        cmd: ServicesRolloutCommand,
    },

    /// Stop a service and all associated tasks
    Stop(ServicesStopArgs),
}

#[derive(Args, Debug)]
pub struct ServicesRunArgs {
    /// Path to the RON manifest describing the services to deploy
    #[arg(index = 1, value_name = "MANIFEST")]
    pub manifest: PathBuf,

    /// Return immediately after submitting the deployment
    #[arg(short = 'd', long = "detach", action = ArgAction::SetTrue)]
    pub detach: bool,

    /// Maximum time to follow deployment progress before returning an error
    #[arg(
        long = "timeout",
        value_name = "DURATION",
        value_parser = parse_cli_duration,
        conflicts_with = "detach"
    )]
    pub timeout: Option<Duration>,
}

#[derive(Args, Debug, Default)]
pub struct ServicesListArgs {
    /// Include stopped services
    #[arg(short = 'a', long)]
    pub all: bool,
}

#[derive(Args, Debug)]
pub struct ServicesInspectArgs {
    /// Service name or full UUID
    #[arg(index = 1, value_name = "SERVICE")]
    pub service: String,

    /// Include unused settings, exact resource values, and replica assignments
    #[arg(long)]
    pub details: bool,
}

#[derive(Args, Debug)]
pub struct ServicesTasksArgs {
    /// Service name or full UUID
    #[arg(index = 1, value_name = "SERVICE")]
    pub service: String,

    /// Output format (wide adds task names, images, and timestamps)
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = TasksListOutputOpt::Table,
        value_name = "FORMAT"
    )]
    pub output: TasksListOutputOpt,

    /// Show full task IDs and untruncated fields
    #[arg(long)]
    pub no_trunc: bool,
}

#[derive(Args, Debug)]
pub struct ServicesLogsArgs {
    /// Service name or full UUID
    #[arg(index = 1, value_name = "SERVICE")]
    pub service: String,

    /// Only include tasks from this service template
    #[arg(long, value_name = "TEMPLATE")]
    pub template: Option<String>,

    /// Follow the selected tasks until their log streams close
    #[arg(short = 'f', long)]
    pub follow: bool,

    /// Number of trailing lines per task, or `all`
    #[arg(
        short = 'n',
        long,
        value_name = "LINES",
        default_value = "all",
        value_parser = parse_log_tail
    )]
    pub tail: String,

    /// Include stdout log frames
    #[arg(long)]
    pub stdout: bool,

    /// Include stderr log frames
    #[arg(long)]
    pub stderr: bool,

    /// Include timestamps when supported by the runtime
    #[arg(long)]
    pub timestamps: bool,
}

#[derive(Args, Debug)]
pub struct ServicesExecArgs {
    /// Service name or full UUID
    #[arg(index = 1, value_name = "SERVICE")]
    pub service: String,

    /// Template to execute in (required when the service has multiple templates)
    #[arg(long, value_name = "TEMPLATE")]
    pub template: Option<String>,

    /// Replica number within the selected template, starting at 1
    #[arg(long, value_name = "NUMBER", value_parser = clap::value_parser!(u16).range(1..))]
    pub replica: Option<u16>,

    #[command(flatten)]
    pub options: ExecOptionsArgs,
}

#[derive(Args, Debug)]
pub struct ServicesStopArgs {
    /// Service name or full UUID
    #[arg(index = 1, value_name = "SERVICE")]
    pub service: String,
}

#[derive(Subcommand, Debug)]
pub enum ServicesRolloutCommand {
    /// Show current rollout progress and diagnostics for one service
    Status(ServicesRolloutStatusArgs),
}

#[derive(Args, Debug)]
pub struct ServicesRolloutStatusArgs {
    /// Service ID (UUID) or service name
    #[arg(index = 1, value_name = "SERVICE")]
    pub service: String,
}

#[derive(Subcommand, Debug)]
pub enum SecretsCommand {
    /// Create a new secret or replace existing metadata
    Create(SecretsCreateArgs),

    /// Update an existing secret value
    Update(SecretsCreateArgs),

    /// List available secrets
    #[command(alias = "ls")]
    List,

    /// Delete secrets by name
    Delete(SecretsDeleteArgs),

    /// Show the latest secret value
    Show(SecretsShowArgs),

    /// Rotate the cluster-wide secret master key
    RotateMasterKey,
}

#[derive(Args, Debug)]
pub struct SecretsCreateArgs {
    /// Secret name
    #[arg(index = 1, value_name = "NAME")]
    pub name: String,

    /// Plaintext value (if omitted, read from stdin)
    #[arg(long = "value", short = 'v')]
    pub value: Option<String>,

    /// Description attached to the secret
    #[arg(long = "description")]
    pub description: Option<String>,

    /// Optional labels in KEY=VALUE form (repeat flag to add multiple labels)
    #[arg(long = "label", value_name = "KEY=VALUE", action = ArgAction::Append)]
    pub labels: Vec<String>,
}

#[derive(Args, Debug)]
pub struct SecretsDeleteArgs {
    /// Secret names to delete
    #[arg(required = true, value_name = "NAME")]
    pub names: Vec<String>,
}

#[derive(Args, Debug)]
pub struct SecretsShowArgs {
    /// Secret name to display
    #[arg(index = 1, value_name = "NAME")]
    pub name: String,

    /// Optional secret version (UUID) to display
    #[arg(long = "version")]
    pub version: Option<Uuid>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum NetworkDriverOpt {
    Vxlan,
    Bridge,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum NetworkRealizationOpt {
    AllNodes,
    OnDemand,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum VolumeBindingOpt {
    Immediate,
    WaitForFirstConsumer,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum VolumeDriverOpt {
    Local,
    Replicated,
}

#[derive(Copy, Clone, Debug, Default, ValueEnum)]
pub enum ReplicatedVolumeFilesystemOpt {
    #[default]
    Ext4,
    Xfs,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum VolumeReclaimOpt {
    Retain,
    Delete,
}

#[derive(Subcommand, Debug)]
pub enum NetworksCommand {
    /// Create a new overlay network in the cluster
    Create(NetworksCreateArgs),

    /// Delete one or more overlay networks
    Delete(NetworksDeleteArgs),

    /// List configured overlay networks
    #[command(alias = "ls")]
    List(NetworksListArgs),

    /// Inspect a specific network and its attached peers
    Inspect(NetworksInspectArgs),

    /// Show per-peer readiness for a network
    Status(NetworksStatusArgs),

    /// List network attachments and their assigned addresses
    Attachments(NetworksAttachmentsArgs),

    /// Manage the reserved NodePort address space on an existing overlay
    Provision {
        #[command(subcommand)]
        cmd: NetworkProvisionCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum NetworkProvisionCommand {
    /// Add verified free prefixes to an existing VXLAN reservation
    Migrate {
        #[arg(long)]
        network_id: Uuid,
        #[arg(long = "cidr", required = true)]
        cidrs: Vec<String>,
        /// Local admin socket for each other writer as NODE_ID=SOCKET (repeat flag)
        #[arg(long = "writer")]
        writers: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum IngressCommand {
    /// Apply an ingress pool from a RON manifest
    Apply(IngressApplyArgs),

    /// List configured ingress pools
    #[command(alias = "ls")]
    List,

    /// Inspect a specific ingress pool
    Inspect(IngressInspectArgs),

    /// Delete one ingress pool
    Delete(IngressDeleteArgs),

    /// List public endpoint targets visible through ingress
    Endpoints(IngressEndpointsArgs),
}

#[derive(Subcommand, Debug)]
pub enum VolumesCommand {
    /// Create a Mantissa-managed volume
    Create(VolumesCreateArgs),

    /// Import an existing host path as a local volume
    Import(VolumesImportArgs),

    /// List known volumes
    #[command(alias = "ls")]
    List,

    /// Inspect the canonical volume object
    Inspect(VolumesInspectArgs),

    /// Show node-local realization state for one volume
    Status(VolumesStatusArgs),

    /// Restore a retained replicated volume
    Restore(VolumesRestoreArgs),

    /// Expand a replicated volume to a larger total capacity
    Expand(VolumesExpandArgs),

    /// Retain a volume or permanently delete its data
    Delete(VolumesDeleteArgs),
}

#[derive(Args, Debug)]
pub struct NetworksCreateArgs {
    /// Human-friendly network name
    #[arg(long = "name", value_name = "NAME")]
    pub name: String,

    /// Optional description for operators
    #[arg(long = "description", value_name = "TEXT")]
    pub description: Option<String>,

    /// Overlay driver to use
    #[arg(long = "driver", value_enum, default_value = "vxlan")]
    pub driver: NetworkDriverOpt,

    /// CIDR range allocated to the overlay (server selects a deterministic default when omitted).
    #[arg(long = "subnet", value_name = "CIDR")]
    pub subnet: Option<String>,

    /// Reserve a prefix for NodePort source addresses (repeat flag).
    #[arg(
        long = "snat-source-cidr",
        value_name = "CIDR",
        conflicts_with = "no_snat_reservation"
    )]
    pub snat_source_cidrs: Vec<String>,

    /// Create this overlay without reserving addresses for NodePort.
    #[arg(long)]
    pub no_snat_reservation: bool,

    /// Explicit VXLAN identifier (auto-assigned when omitted)
    #[arg(long = "vni", value_name = "VNI")]
    pub vni: Option<u32>,

    /// MTU for the overlay (0 uses driver default)
    #[arg(long = "mtu", value_name = "BYTES")]
    pub mtu: Option<u32>,

    /// Optional BPF program identifiers to add or use in place of driver defaults (repeat flag).
    #[arg(long = "bpf-program", value_name = "PROGRAM", action = ArgAction::Append)]
    pub bpf_programs: Vec<String>,

    /// Local dataplane realization policy for this network.
    #[arg(long = "realization", value_enum)]
    pub realization: Option<NetworkRealizationOpt>,

    /// Mark the network spec read-only after creation
    #[arg(long = "sealed", action = ArgAction::SetTrue)]
    pub sealed: bool,
}

#[derive(Args, Debug)]
pub struct NetworksDeleteArgs {
    /// Exact network names or UUIDs to delete
    #[arg(index = 1, value_name = "NAME-OR-UUID", required = true, num_args = 1..)]
    pub selectors: Vec<String>,
}

#[derive(Args, Debug, Default)]
pub struct NetworksListArgs {}

#[derive(Args, Debug)]
pub struct NetworksInspectArgs {
    /// Network UUID to inspect
    #[arg(index = 1, value_name = "ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct NetworksStatusArgs {
    /// Network UUID to query
    #[arg(index = 1, value_name = "ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct NetworksAttachmentsArgs {
    /// Network UUID whose attachments should be listed
    #[arg(index = 1, value_name = "ID")]
    pub id: String,
}

#[derive(Args, Debug)]
pub struct IngressApplyArgs {
    /// RON ingress pool manifest to apply
    #[arg(index = 1, value_name = "FILE")]
    pub file: PathBuf,
}

#[derive(Args, Debug)]
pub struct IngressInspectArgs {
    /// Ingress pool name or UUID to inspect
    #[arg(index = 1, value_name = "NAME_OR_ID")]
    pub selector: String,
}

#[derive(Args, Debug)]
pub struct IngressDeleteArgs {
    /// Ingress pool name or UUID to delete
    #[arg(index = 1, value_name = "NAME_OR_ID")]
    pub selector: String,
}

#[derive(Args, Debug, Default)]
pub struct IngressEndpointsArgs {
    /// Service UUID or name filter
    #[arg(long = "service", value_name = "SERVICE")]
    pub service: Option<String>,

    /// Service template name filter
    #[arg(long = "template", value_name = "TEMPLATE")]
    pub template: Option<String>,

    /// Ingress pool name filter
    #[arg(long = "pool", value_name = "POOL")]
    pub pool: Option<String>,

    /// Public port filter
    #[arg(long = "port", value_name = "PORT")]
    pub port: Option<u16>,

    /// Only show ready endpoint targets
    #[arg(long = "ready", action = ArgAction::SetTrue)]
    pub ready_only: bool,
}

#[derive(Args, Debug)]
pub struct VolumesCreateArgs {
    /// Human-friendly volume name
    #[arg(long = "name", value_name = "NAME")]
    pub name: String,

    /// Storage driver to use
    #[arg(long = "driver", value_enum, default_value = "local")]
    pub driver: VolumeDriverOpt,

    /// Filesystem to create inside a replicated volume
    #[arg(long = "filesystem", value_enum, default_value = "ext4")]
    pub filesystem: ReplicatedVolumeFilesystemOpt,

    /// Explicit uid ownership for managed volumes. Requires --gid
    #[arg(long = "uid", value_name = "UID")]
    pub uid: Option<u32>,

    /// Explicit gid ownership for managed volumes. Requires --uid
    #[arg(long = "gid", value_name = "GID")]
    pub gid: Option<u32>,

    /// Group-writable ownership for managed volumes without changing the daemon uid
    #[arg(long = "fs-group", value_name = "GID")]
    pub fs_group: Option<u32>,

    /// Volume binding policy
    #[arg(
        long = "binding",
        value_enum,
        default_value = "wait-for-first-consumer"
    )]
    pub binding: VolumeBindingOpt,

    /// Volume reclaim policy
    #[arg(long = "reclaim", value_enum, default_value = "retain")]
    pub reclaim: VolumeReclaimOpt,

    /// Optional capacity hint in bytes or with a unit (1GiB, 10GB)
    #[arg(long = "capacity", value_name = "QUANTITY", value_parser = parse_bytes)]
    pub capacity_bytes: Option<u64>,

    /// Optional labels in KEY=VALUE form (repeat flag to add multiple labels)
    #[arg(long = "label", value_name = "KEY=VALUE", action = ArgAction::Append)]
    pub labels: Vec<String>,

    /// Bound node selector when using immediate binding (UUID or hostname)
    #[arg(long = "node", value_name = "NODE")]
    pub node: Option<String>,
}

#[derive(Args, Debug)]
pub struct VolumesImportArgs {
    /// Human-friendly volume name
    #[arg(long = "name", value_name = "NAME")]
    pub name: String,

    /// Node selector hosting the imported path (UUID or hostname)
    #[arg(long = "node", value_name = "NODE")]
    pub node: String,

    /// Absolute host path to import
    #[arg(long = "path", value_name = "PATH")]
    pub path: PathBuf,

    /// Optional capacity hint in bytes or with a unit (1GiB, 10GB)
    #[arg(long = "capacity", value_name = "QUANTITY", value_parser = parse_bytes)]
    pub capacity_bytes: Option<u64>,

    /// Optional labels in KEY=VALUE form (repeat flag to add multiple labels)
    #[arg(long = "label", value_name = "KEY=VALUE", action = ArgAction::Append)]
    pub labels: Vec<String>,
}

#[derive(Args, Debug)]
pub struct VolumesInspectArgs {
    /// Volume UUID or name to inspect
    #[arg(index = 1, value_name = "ID-OR-NAME")]
    pub selector: String,
}

#[derive(Args, Debug)]
pub struct VolumesStatusArgs {
    /// Volume UUID or name to query
    #[arg(index = 1, value_name = "ID-OR-NAME")]
    pub selector: String,
}

#[derive(Args, Debug)]
pub struct VolumesRestoreArgs {
    /// Retained volume UUID or name to restore
    #[arg(index = 1, value_name = "ID-OR-NAME")]
    pub selector: String,
}

#[derive(Args, Debug)]
pub struct VolumesExpandArgs {
    /// Replicated volume UUID or name to expand
    #[arg(index = 1, value_name = "ID-OR-NAME")]
    pub selector: String,

    /// New total capacity in bytes or with a unit (20GiB)
    #[arg(long = "capacity", value_name = "QUANTITY", value_parser = parse_bytes)]
    pub capacity_bytes: u64,
}

#[derive(Args, Debug)]
pub struct VolumesDeleteArgs {
    /// Volume UUID or name to delete
    #[arg(index = 1, value_name = "ID-OR-NAME")]
    pub selector: String,

    /// Permanently remove managed backing data, including retained replicas
    #[arg(long = "delete-data", action = ArgAction::SetTrue)]
    pub delete_data: bool,
}

#[derive(Args, Debug)]
pub struct SubmitArgs {
    /// The description of the task to deploy in .yml format
    #[arg(index = 1)]
    pub input: String,

    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,
}

#[derive(Args, Debug)]
pub struct MergeArgs {
    /// Source cluster lineage identifier (`CLUSTER_UUID`)
    #[arg(index = 1, value_name = "SOURCE_CLUSTER_ID")]
    pub source_cluster_id: String,

    /// Destination cluster lineage identifier (`CLUSTER_UUID`)
    #[arg(index = 2, value_name = "DESTINATION_CLUSTER_ID")]
    pub destination_cluster_id: String,

    /// Validate and record the operation without applying control-plane changes.
    #[arg(long = "dry-run", action = ArgAction::SetTrue)]
    pub dry_run: bool,

    /// Service behavior policy applied when the merge commits.
    #[arg(long = "services", value_enum, default_value = "rebalance")]
    pub services: MergeServicePolicyOpt,

    /// Earlier cluster operation that must finalize before this merge can start.
    /// If that operation aborts, this merge also aborts. Repeat the flag when
    /// operations on both the source and destination must finish first.
    #[arg(
        long = "depends-on",
        value_name = "OPERATION_ID",
        action = ArgAction::Append
    )]
    pub dependency_operation_ids: Vec<Uuid>,

    /// Wait until the local daemon reports the operation finalized or aborted.
    #[arg(long = "wait", action = ArgAction::SetTrue)]
    pub wait: bool,

    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,
}

#[derive(Args, Debug)]
pub struct ClusterNameArgs {
    /// Cluster lineage identifier (`CLUSTER_UUID`)
    #[arg(index = 1, value_name = "CLUSTER_ID")]
    pub cluster_id: String,

    /// Friendly name to apply to this cluster lineage
    #[arg(index = 2, value_name = "NAME")]
    pub name: String,
}

#[derive(Args, Debug)]
pub struct SplitArgs {
    /// Optional cluster lineage identifier (`CLUSTER_UUID`).
    /// When omitted, the local active cluster is used.
    #[arg(long = "cluster", value_name = "CLUSTER_ID")]
    pub cluster: Option<String>,

    /// Start an interactive split planner with left/right node assignment.
    #[arg(
        long = "interactive",
        action = ArgAction::SetTrue,
        conflicts_with_all = ["filter_per_gpu", "by", "by_label", "values", "remainder_name"]
    )]
    pub interactive: bool,

    /// Built-in simple split by GPU vendor list (example: --filter-per-gpu NVIDIA,AMD).
    #[arg(
        long = "filter-per-gpu",
        value_name = "VENDORS",
        value_delimiter = ',',
        num_args = 1..,
        conflicts_with_all = ["by", "by_label", "values", "interactive"]
    )]
    pub filter_per_gpu: Vec<String>,

    /// Generic split selector kind.
    #[arg(
        long = "by",
        value_enum,
        value_name = "FILTER",
        required_unless_present_any = ["filter_per_gpu", "interactive", "by_label"]
    )]
    pub by: Option<SplitFilterOpt>,

    /// Dynamic node label key matched by `--values` (example: --by-label topology.zone).
    #[arg(
        long = "by-label",
        value_name = "KEY",
        conflicts_with_all = ["filter_per_gpu", "by", "interactive"]
    )]
    pub by_label: Option<String>,

    /// Comma-separated selector values matched by `--by` (example: --values Intel,AMD).
    #[arg(
        long = "values",
        value_name = "VALUES",
        value_delimiter = ',',
        num_args = 1..,
        required_unless_present_any = ["filter_per_gpu", "interactive"]
    )]
    pub values: Vec<String>,

    /// Name for the automatic fallback split target when nodes do not match any listed value.
    #[arg(
        long = "remainder-name",
        value_name = "NAME",
        default_value = "other",
        conflicts_with = "interactive"
    )]
    pub remainder_name: String,

    /// Left partition name used by `--interactive`.
    #[arg(long = "left-name", value_name = "NAME", default_value = "left")]
    pub left_name: String,

    /// Right partition name used by `--interactive`.
    #[arg(long = "right-name", value_name = "NAME", default_value = "right")]
    pub right_name: String,

    /// Validate and record the operation without applying control-plane changes.
    #[arg(long = "dry-run", action = ArgAction::SetTrue)]
    pub dry_run: bool,

    /// Service behavior policy applied when the split commits.
    #[arg(long = "services", value_enum, default_value = "partitioned")]
    pub services: SplitServicePolicyOpt,

    /// Overlay/network behavior policy applied when the split commits.
    #[arg(long = "networks", value_enum, default_value = "isolate")]
    pub networks: SplitNetworkPolicyOpt,

    /// Wait until the local daemon reports the operation finalized or aborted.
    #[arg(long = "wait", action = ArgAction::SetTrue)]
    pub wait: bool,

    /// Print debug information verbosely
    #[arg(short = 'd', action = ArgAction::SetTrue)]
    pub debug: bool,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum SplitFilterOpt {
    GpuVendor,
    GpuModel,
    CpuVendor,
    CpuBrand,
    GpuCount,
    CpuCores,
    CpuLogical,
    MemoryTotalKb,
    MemoryTotalBytes,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum SplitServicePolicyOpt {
    Partitioned,
    Preserve,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum SplitNetworkPolicyOpt {
    Isolate,
    Preserve,
}

impl From<SplitFilterOpt> for mantissa_client::clusters::SplitFilterKind {
    /// Convert CLI split-filter selectors to client split-filter selectors.
    fn from(value: SplitFilterOpt) -> Self {
        match value {
            SplitFilterOpt::GpuVendor => mantissa_client::clusters::SplitFilterKind::GpuVendor,
            SplitFilterOpt::GpuModel => mantissa_client::clusters::SplitFilterKind::GpuModel,
            SplitFilterOpt::CpuVendor => mantissa_client::clusters::SplitFilterKind::CpuVendor,
            SplitFilterOpt::CpuBrand => mantissa_client::clusters::SplitFilterKind::CpuBrand,
            SplitFilterOpt::GpuCount => mantissa_client::clusters::SplitFilterKind::GpuCount,
            SplitFilterOpt::CpuCores => mantissa_client::clusters::SplitFilterKind::CpuCores,
            SplitFilterOpt::CpuLogical => mantissa_client::clusters::SplitFilterKind::CpuLogical,
            SplitFilterOpt::MemoryTotalKb => {
                mantissa_client::clusters::SplitFilterKind::MemoryTotalKb
            }
            SplitFilterOpt::MemoryTotalBytes => {
                mantissa_client::clusters::SplitFilterKind::MemoryTotalBytes
            }
        }
    }
}

impl From<SplitServicePolicyOpt> for mantissa_client::clusters::SplitServicePolicy {
    /// Convert CLI split service-policy options to client split service-policy values.
    fn from(value: SplitServicePolicyOpt) -> Self {
        match value {
            SplitServicePolicyOpt::Partitioned => {
                mantissa_client::clusters::SplitServicePolicy::Partitioned
            }
            SplitServicePolicyOpt::Preserve => {
                mantissa_client::clusters::SplitServicePolicy::Preserve
            }
        }
    }
}

impl From<SplitNetworkPolicyOpt> for mantissa_client::clusters::SplitNetworkPolicy {
    /// Convert CLI split network-policy options to client split network-policy values.
    fn from(value: SplitNetworkPolicyOpt) -> Self {
        match value {
            SplitNetworkPolicyOpt::Isolate => {
                mantissa_client::clusters::SplitNetworkPolicy::Isolate
            }
            SplitNetworkPolicyOpt::Preserve => {
                mantissa_client::clusters::SplitNetworkPolicy::Preserve
            }
        }
    }
}

impl From<SplitArgs> for mantissa_client::clusters::SplitCommandRequest {
    /// Convert split CLI arguments into the client request consumed by split orchestration.
    fn from(value: SplitArgs) -> Self {
        Self {
            source_cluster_id: value.cluster,
            interactive: value.interactive,
            filter_per_gpu: value.filter_per_gpu,
            filter: value.by.map(Into::into),
            label_key: value.by_label,
            values: value.values,
            remainder_name: value.remainder_name,
            left_name: value.left_name,
            right_name: value.right_name,
            dry_run: value.dry_run,
            service_policy: value.services.into(),
            network_policy: value.networks.into(),
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum MergeServicePolicyOpt {
    Rebalance,
    Preserve,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both command names preserve arguments after the option separator.
    #[test]
    fn sandbox_alias_preserves_command_arguments() {
        let id = Uuid::new_v4();

        for name in ["sandboxes", "sbx"] {
            let parsed = MantissaCli::try_parse_from([
                "mantissa",
                name,
                "exec",
                &id.to_string(),
                "--",
                "sh",
                "-c",
                "echo hello",
            ])
            .expect("parse sandbox exec");

            let Command::Sandboxes {
                cmd:
                    SandboxesCommand::Exec {
                        id: target,
                        tty: false,
                        command,
                    },
            } = parsed.cmd
            else {
                panic!("{name} did not select sandbox exec");
            };

            assert_eq!(target, id);
            assert_eq!(command, ["sh", "-c", "echo hello"]);
        }
    }

    /// Shell and explicit terminal commands address the same workspace by UUID.
    #[test]
    fn sandbox_terminal_commands() {
        let id = Uuid::new_v4();
        let target = id.to_string();
        let shell = MantissaCli::try_parse_from(["mantissa", "sbx", "shell", &target])
            .expect("parse sandbox shell");
        assert!(matches!(shell.cmd, Command::Sandboxes {
            cmd: SandboxesCommand::Shell { id: selected }
        } if selected == id));

        let exec = MantissaCli::try_parse_from([
            "mantissa",
            "sandboxes",
            "exec",
            "--tty",
            &target,
            "--",
            "bash",
            "-l",
        ])
        .expect("parse sandbox terminal command");
        assert!(matches!(exec.cmd, Command::Sandboxes {
            cmd: SandboxesCommand::Exec { id: selected, tty: true, command }
        } if selected == id && command == ["bash", "-l"]));
    }

    #[test]
    fn init_detach_parses_with_daemon_log_options() {
        let cli = MantissaCli::try_parse_from([
            "mantissa",
            "--listen",
            "127.0.0.1:6578",
            "init",
            "--detach",
            "--log-file",
            "/tmp/mantissa.log",
            "--detach-timeout",
            "250ms",
            "--master-key-passphrase-file",
            "/tmp/passphrase",
        ])
        .unwrap();

        match cli.cmd {
            Command::Init(args) => {
                assert!(args.detach);
                assert_eq!(args.log_file, Some(PathBuf::from("/tmp/mantissa.log")));
                assert_eq!(args.detach_timeout, Duration::from_millis(250));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn init_rest_options_parse() {
        let cli = MantissaCli::try_parse_from([
            "mantissa",
            "init",
            "--rest",
            "--rest-addr",
            "127.0.0.1:6580",
            "--rest-tls-cert",
            "/tmp/rest.crt",
            "--rest-tls-key",
            "/tmp/rest.key",
            "--rest-client-ca",
            "/tmp/rest-clients.pem",
            "--rest-client-cert-sha256",
            "sha256:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
        ])
        .unwrap();

        match cli.cmd {
            Command::Init(args) => {
                assert!(args.rest);
                assert_eq!(args.rest_addr, Some("127.0.0.1:6580".parse().unwrap()));
                assert_eq!(args.rest_tls_cert, Some(PathBuf::from("/tmp/rest.crt")));
                assert_eq!(args.rest_tls_key, Some(PathBuf::from("/tmp/rest.key")));
                assert_eq!(
                    args.rest_client_ca,
                    Some(PathBuf::from("/tmp/rest-clients.pem"))
                );
                assert_eq!(
                    args.rest_client_cert_sha256,
                    vec![
                        "sha256:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
                            .to_string()
                    ]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn rest_token_commands_parse() {
        let show = MantissaCli::try_parse_from(["mantissa", "rest", "token", "show"]).unwrap();
        assert!(matches!(
            show.cmd,
            Command::Rest {
                cmd: RestCommand::Token {
                    cmd: RestTokenCommand::Show
                }
            }
        ));

        let rotate = MantissaCli::try_parse_from(["mantissa", "rest", "token", "rotate"]).unwrap();
        assert!(matches!(
            rotate.cmd,
            Command::Rest {
                cmd: RestCommand::Token {
                    cmd: RestTokenCommand::Rotate
                }
            }
        ));
    }

    #[test]
    fn cluster_transition_wait_flags_parse() {
        let merge = MantissaCli::try_parse_from([
            "mantissa",
            "clusters",
            "merge",
            "10000000-0000-0000-0000-000000000001",
            "20000000-0000-0000-0000-000000000002",
            "--wait",
        ])
        .unwrap();
        match merge.cmd {
            Command::Clusters {
                cmd:
                    ClustersCommand::Merge(MergeArgs {
                        wait,
                        dependency_operation_ids,
                        ..
                    }),
            } => {
                assert!(wait);
                assert!(
                    dependency_operation_ids.is_empty(),
                    "merge dependencies must remain optional"
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let split = MantissaCli::try_parse_from([
            "mantissa",
            "clusters",
            "split",
            "--interactive",
            "--wait",
        ])
        .unwrap();
        assert!(matches!(
            split.cmd,
            Command::Clusters {
                cmd: ClustersCommand::Split(SplitArgs { wait: true, .. })
            }
        ));
    }

    #[test]
    fn cluster_merge_dependencies_parse() {
        let first_dependency = Uuid::from_u128(1);
        let second_dependency = Uuid::from_u128(2);
        let merge = MantissaCli::try_parse_from([
            "mantissa",
            "clusters",
            "merge",
            "10000000-0000-0000-0000-000000000001",
            "20000000-0000-0000-0000-000000000002",
            "--depends-on",
            &first_dependency.to_string(),
            "--depends-on",
            &second_dependency.to_string(),
        ])
        .unwrap();

        match merge.cmd {
            Command::Clusters {
                cmd:
                    ClustersCommand::Merge(MergeArgs {
                        dependency_operation_ids,
                        ..
                    }),
            } => assert_eq!(
                dependency_operation_ids,
                vec![first_dependency, second_dependency]
            ),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn ingress_commands_parse_without_pools_subcommand() {
        let apply = MantissaCli::try_parse_from(["mantissa", "ingress", "apply", "public-web.ron"])
            .unwrap();
        assert!(matches!(
            apply.cmd,
            Command::Ingress {
                cmd: IngressCommand::Apply(IngressApplyArgs { file })
            } if file.as_path() == std::path::Path::new("public-web.ron")
        ));

        let inspect =
            MantissaCli::try_parse_from(["mantissa", "ingress", "inspect", "public-web"]).unwrap();
        assert!(matches!(
            inspect.cmd,
            Command::Ingress {
                cmd: IngressCommand::Inspect(IngressInspectArgs { selector })
            } if selector == "public-web"
        ));

        let delete = MantissaCli::try_parse_from([
            "mantissa",
            "ingress",
            "delete",
            "44d38008-d576-8ef0-70b9-6dd107ea6337",
        ])
        .unwrap();
        assert!(matches!(
            delete.cmd,
            Command::Ingress {
                cmd: IngressCommand::Delete(IngressDeleteArgs { selector })
            } if selector == "44d38008-d576-8ef0-70b9-6dd107ea6337"
        ));

        let endpoints = MantissaCli::try_parse_from([
            "mantissa",
            "ingress",
            "endpoints",
            "--pool",
            "public-web",
            "--service",
            "web",
            "--template",
            "api",
            "--port",
            "8080",
            "--ready",
        ])
        .unwrap();
        assert!(matches!(
            endpoints.cmd,
            Command::Ingress {
                cmd: IngressCommand::Endpoints(IngressEndpointsArgs {
                    pool: Some(pool),
                    service: Some(service),
                    template: Some(template),
                    port: Some(8080),
                    ready_only: true,
                })
            } if pool == "public-web" && service == "web" && template == "api"
        ));

        assert!(MantissaCli::try_parse_from(["mantissa", "ingress", "pools", "list"]).is_err());
    }

    /// All ad hoc workload commands convert readable quantities to the same client units.
    #[test]
    fn workload_resource_quantities_parse_consistently() {
        for (group, command) in [("tasks", "start"), ("jobs", "run"), ("agents", "submit")] {
            let parsed = MantissaCli::try_parse_from([
                "mantissa",
                group,
                command,
                "demo",
                "--image",
                "alpine:3.20",
                "--cpu",
                "1.25",
                "--memory",
                "512KiB",
            ])
            .unwrap();

            let quantities = match parsed.cmd {
                Command::Tasks {
                    cmd: TasksCommand::Start(args),
                } => (args.cpu_millis, args.memory_bytes),
                Command::Jobs {
                    cmd: JobsCommand::Run(args),
                } => (args.cpu_millis.unwrap(), args.memory_bytes.unwrap()),
                Command::Agents {
                    cmd: AgentsCommand::Submit(args),
                } => (args.cpu_millis, args.memory_bytes),
                _ => panic!("unexpected workload command"),
            };

            assert_eq!(quantities, (1250, 512 << 10));
        }
    }

    /// Every submission command must parse the same per-device requirements.
    #[test]
    fn workload_gpu_requirements_parse_consistently() {
        for command in [
            &["tasks", "start", "demo"][..],
            &["jobs", "run", "demo"],
            &["agents", "submit", "demo"],
            &[
                "sbx",
                "create",
                "--execution-platform",
                "oci",
                "--cpu",
                "1",
                "--memory",
                "4GiB",
            ],
        ] {
            let args = ["mantissa"]
                .into_iter()
                .chain(command.iter().copied())
                .chain(["--image", "inference"]);
            let parsed = MantissaCli::try_parse_from(args.clone().chain([
                "--gpu-count",
                "4",
                "--gpu-model",
                "H100",
                "--gpu-min-memory",
                "70GiB",
                "--gpu-min-compute-capability",
                "9.0",
            ]))
            .unwrap();

            let gpu: mantissa_client::gpu::GpuRequest = match parsed.cmd {
                Command::Tasks {
                    cmd: TasksCommand::Start(args),
                } => args.gpu.into(),
                Command::Jobs {
                    cmd: JobsCommand::Run(args),
                } => args.gpu.into(),
                Command::Agents {
                    cmd: AgentsCommand::Submit(args),
                } => args.gpu.into(),
                Command::Sandboxes {
                    cmd: SandboxesCommand::Create { gpu, .. },
                } => gpu.into(),
                _ => panic!("unexpected workload command"),
            };

            assert_eq!(gpu.count, 4);
            assert_eq!(gpu.model, "H100");
            assert_eq!(gpu.min_memory_bytes, 70 << 30);
            assert_eq!(gpu.min_compute_capability, "9.0".parse().unwrap());

            let missing_count = MantissaCli::try_parse_from(args.chain(["--gpu-model", "H100"]));
            assert_eq!(
                missing_count.unwrap_err().kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
        }
    }

    /// Renaming flags must preserve default requests and the separation from manifest resources.
    #[test]
    fn workload_resource_defaults_and_manifest_conflicts_are_preserved() {
        for (group, command) in [("tasks", "start"), ("jobs", "run"), ("agents", "submit")] {
            let parsed = MantissaCli::try_parse_from([
                "mantissa",
                group,
                command,
                "demo",
                "--image",
                "alpine:3.20",
            ])
            .unwrap();

            match parsed.cmd {
                Command::Tasks {
                    cmd: TasksCommand::Start(args),
                } => {
                    assert_eq!((args.cpu_millis, args.memory_bytes), (1000, 512 << 20));
                }
                Command::Jobs {
                    cmd: JobsCommand::Run(args),
                } => {
                    assert_eq!((args.cpu_millis, args.memory_bytes), (None, None));
                }
                Command::Agents {
                    cmd: AgentsCommand::Submit(args),
                } => {
                    assert_eq!((args.cpu_millis, args.memory_bytes), (1000, 512 << 20));
                }
                _ => panic!("unexpected workload command"),
            }
        }

        MantissaCli::try_parse_from(["mantissa", "agents", "run", "--file", "agent.ron"])
            .expect("an agent manifest supplies its own resource requirements");

        for (flag, value) in [
            ("--cpu", "500m"),
            ("--memory", "1GiB"),
            ("--gpu-count", "1"),
        ] {
            let parsed = MantissaCli::try_parse_from([
                "mantissa", "jobs", "run", "--file", "job.ron", flag, value,
            ]);

            assert_eq!(
                parsed.unwrap_err().kind(),
                clap::error::ErrorKind::ArgumentConflict
            );
        }
    }

    /// Imported volume capacity uses the same byte parser as create and expand.
    #[test]
    fn volume_import_parses_capacity_units() {
        let parsed = MantissaCli::try_parse_from([
            "mantissa",
            "volumes",
            "import",
            "--name",
            "data",
            "--node",
            "local",
            "--path",
            "/data",
            "--capacity",
            "1.5GiB",
        ])
        .unwrap();

        assert!(matches!(
            parsed.cmd,
            Command::Volumes {
                cmd: VolumesCommand::Import(VolumesImportArgs {
                    capacity_bytes: Some(1610612736),
                    ..
                })
            }
        ));
    }

    /// Create preserves the local default and accepts binary capacity units for replicated volumes.
    #[test]
    fn volume_create_driver_defaults_to_local_and_accepts_replicated() {
        let local =
            MantissaCli::try_parse_from(["mantissa", "volumes", "create", "--name", "data"])
                .unwrap();

        assert!(matches!(
            local.cmd,
            Command::Volumes {
                cmd: VolumesCommand::Create(VolumesCreateArgs {
                    driver: VolumeDriverOpt::Local,
                    ..
                })
            }
        ));

        let replicated = MantissaCli::try_parse_from([
            "mantissa",
            "volumes",
            "create",
            "--name",
            "data",
            "--driver",
            "replicated",
            "--capacity",
            "300MiB",
            "--filesystem",
            "xfs",
        ])
        .unwrap();

        assert!(matches!(
            replicated.cmd,
            Command::Volumes {
                cmd: VolumesCommand::Create(VolumesCreateArgs {
                    driver: VolumeDriverOpt::Replicated,
                    filesystem: ReplicatedVolumeFilesystemOpt::Xfs,
                    capacity_bytes: Some(314572800),
                    ..
                })
            }
        ));
    }

    #[test]
    fn volume_restore_and_permanent_delete_parse() {
        let restore =
            MantissaCli::try_parse_from(["mantissa", "volumes", "restore", "database"]).unwrap();

        assert!(matches!(
            restore.cmd,
            Command::Volumes {
                cmd: VolumesCommand::Restore(VolumesRestoreArgs { selector })
            } if selector == "database"
        ));

        let delete = MantissaCli::try_parse_from([
            "mantissa",
            "volumes",
            "delete",
            "database",
            "--delete-data",
        ])
        .unwrap();

        assert!(matches!(
            delete.cmd,
            Command::Volumes {
                cmd: VolumesCommand::Delete(VolumesDeleteArgs {
                    selector,
                    delete_data: true,
                })
            } if selector == "database"
        ));
    }

    /// Volume expansion converts the requested total to bytes before dispatch.
    #[test]
    fn volume_expand_parses_the_target_total() {
        let expand = MantissaCli::try_parse_from([
            "mantissa",
            "volumes",
            "expand",
            "database",
            "--capacity",
            "20GiB",
        ])
        .unwrap();

        assert!(matches!(
            expand.cmd,
            Command::Volumes {
                cmd: VolumesCommand::Expand(VolumesExpandArgs {
                    selector,
                    capacity_bytes: 21474836480,
                })
            } if selector == "database"
        ));
    }

    #[test]
    fn root_lifecycle_commands_parse_state_dir_options() {
        let status = MantissaCli::try_parse_from([
            "mantissa",
            "status",
            "--state-dir",
            "/tmp/mantissa-state",
        ])
        .unwrap();
        assert!(matches!(
            status.cmd,
            Command::Status(DaemonStatusArgs { state_dir: Some(path) })
                if path.as_path() == std::path::Path::new("/tmp/mantissa-state")
        ));

        let shutdown = MantissaCli::try_parse_from([
            "mantissa",
            "shutdown",
            "--state-dir",
            "/tmp/mantissa-state",
            "--force",
            "--timeout",
            "1s",
        ])
        .unwrap();
        assert!(matches!(
            shutdown.cmd,
            Command::Shutdown(DaemonShutdownArgs { force: true, timeout, .. })
                if timeout == Duration::from_secs(1)
        ));
    }

    #[test]
    fn init_log_file_requires_detach() {
        let parsed =
            MantissaCli::try_parse_from(["mantissa", "init", "--log-file", "/tmp/mantissa.log"]);

        assert!(parsed.is_err());
    }
}
