//! Standalone sandboxes use one workload for the lifetime of a private workspace.

use crate::config::ClientConfig;
use crate::connection;
use crate::gpu::GpuRequest;
use crate::resources::WorkloadResources;
use anyhow::{Context, Result, bail};
use mantissa_protocol::sandboxes_capnp::{self as wire, sandbox_result, sandboxes};
use mantissa_protocol::task::{task_exec_session, task_log_sink};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use wire::failure::Code;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateSandbox {
    pub request_id: Uuid,
    pub image: String,
    pub execution_platform: String,
    pub resources: WorkloadResources,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u32,
}

/// Admission and startup count against the same fifteen minutes as commands.
fn default_timeout() -> u32 {
    900
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Sandbox {
    pub id: Uuid,
    pub node_id: Uuid,
    pub image: String,
    pub execution_platform: String,
    pub resources: WorkloadResources,
    /// Worker inventory IDs reserved for this workspace across all commands.
    pub gpu_device_ids: Vec<String>,
    pub expires_at: u64,
    pub state: &'static str,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SandboxPage {
    pub items: Vec<Sandbox>,
    pub next: Option<Uuid>,
}

/// Preserve daemon decisions so callers can distinguish a rejected command
/// from a lost reply after the worker may already have executed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxError {
    pub code: Code,
    pub message: String,
}

impl std::fmt::Display for SandboxError {
    /// Display the daemon's diagnostic without the protocol representation.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SandboxError {}

impl SandboxError {
    /// Retain the machine-readable reason for an unsuccessful operation.
    pub fn read(value: wire::failure::Reader<'_>) -> Result<Self> {
        Ok(Self {
            code: value.get_code()?,
            message: value.get_message()?.to_str()?.to_owned(),
        })
    }
}

/// Obtain the capability on the chosen daemon. Create retries must use that daemon.
pub async fn connect(cfg: &ClientConfig) -> Result<sandboxes::Client> {
    let session = connection::get_local_session(cfg).await?;
    Ok(session
        .get_sandboxes_request()
        .send()
        .pipeline
        .get_sandboxes())
}

/// Submit once and tell callers whether this request recovered an earlier assignment.
pub async fn create(client: &sandboxes::Client, spec: &CreateSandbox) -> Result<(Sandbox, bool)> {
    let mut request = client.create_request();
    let mut body = request.get().init_request();
    body.set_request_id(spec.request_id.as_bytes());
    body.set_image(&spec.image);
    body.set_execution_platform(&spec.execution_platform);
    body.set_timeout_secs(spec.timeout_secs);

    let mut resources = body.init_resources();
    resources.set_cpu_millis(spec.resources.cpu_millis);
    resources.set_memory_mb(spec.resources.memory_mb);
    spec.resources.gpu.write(|| resources.reborrow().init_gpu());

    let response = request.send().promise.await?;
    let result = response.get()?.get_result()?;
    let sandbox = read_result(result)?.context("sandbox removed during admission")?;

    Ok((sandbox, result.get_replayed()))
}

/// Read one page from the local replicated view in ascending UUID order.
pub async fn list(
    client: &sandboxes::Client,
    after: Option<Uuid>,
    limit: u16,
) -> Result<SandboxPage> {
    let mut request = client.list_request();
    if let Some(after) = after {
        request.get().set_after(after.as_bytes());
    }
    request.get().set_limit(limit);

    let response = request.send().promise.await?;
    let page = response.get()?;
    let items = page
        .get_items()?
        .iter()
        .map(read_sandbox)
        .collect::<Result<_>>()?;
    let next = page.get_next()?;

    Ok(SandboxPage {
        items,
        next: (!next.is_empty())
            .then(|| Uuid::from_slice(next))
            .transpose()?,
    })
}

/// Ask the worker for live state, including startup failures.
pub async fn inspect(client: &sandboxes::Client, id: Uuid) -> Result<Sandbox> {
    let mut request = client.inspect_request();
    request.get().set_id(id.as_bytes());

    let response = request.send().promise.await?;
    read_result(response.get()?.get_result()?)?.context("unexpected removal response to inspect")
}

/// Request cleanup. An empty result confirms that cleanup already finished.
pub async fn terminate(client: &sandboxes::Client, id: Uuid) -> Result<Option<Sandbox>> {
    let mut request = client.terminate_request();
    request.get().set_id(id.as_bytes());

    let response = request.send().promise.await?;
    read_result(response.get()?.get_result()?)
}

/// A terminal always receives input and combines stdout and stderr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecInput {
    Closed,
    Stdin,
    Terminal { width: u16, height: u16 },
}

/// Start a single command. A lost reply must never cause automatic replay.
pub async fn exec(
    client: &sandboxes::Client,
    id: Uuid,
    command: &[String],
    input: ExecInput,
    sink: task_log_sink::Client,
) -> Result<task_exec_session::Client> {
    let mut request = client.exec_request();
    let mut body = request.get();
    body.set_id(id.as_bytes());
    body.set_stdin(input != ExecInput::Closed);
    body.set_sink(sink);

    if let ExecInput::Terminal { width, height } = input {
        let mut terminal = body.reborrow().init_terminal();
        terminal.set_width(width);
        terminal.set_height(height);
    }

    let mut args = body.init_command(command.len().try_into()?);
    for (index, arg) in command.iter().enumerate() {
        args.set(index as u32, arg);
    }

    let response = request
        .send()
        .promise
        .await
        .context("sandbox command outcome unknown")?;
    let result = response.get()?;
    if result.has_failure() {
        bail!(SandboxError::read(result.get_failure()?)?);
    }

    Ok(result.get_session()?)
}

/// Decode the common lifecycle reply while preserving confirmed removal.
fn read_result(result: sandbox_result::Reader<'_>) -> Result<Option<Sandbox>> {
    match result.which()? {
        sandbox_result::Sandbox(value) => Ok(Some(read_sandbox(value?)?)),
        sandbox_result::Removed(()) => Ok(None),
        sandbox_result::Failure(error) => Err(SandboxError::read(error?)?.into()),
    }
}

/// Translate a worker record into the same representation for CLI and HTTP.
fn read_sandbox(value: wire::sandbox::Reader<'_>) -> Result<Sandbox> {
    let resources = value.get_resources()?;
    let reason = value.get_reason()?.to_str()?;

    Ok(Sandbox {
        id: Uuid::from_slice(value.get_id()?)?,
        node_id: Uuid::from_slice(value.get_node_id()?)?,
        image: value.get_image()?.to_str()?.to_owned(),
        execution_platform: value.get_execution_platform()?.to_str()?.to_owned(),
        resources: WorkloadResources {
            cpu_millis: resources.get_cpu_millis(),
            memory_mb: resources.get_memory_mb(),
            gpu: GpuRequest::read(resources.get_gpu()?)?,
        },
        gpu_device_ids: value
            .get_gpu_device_ids()?
            .iter()
            .map(|id| Ok(id?.to_string()?))
            .collect::<Result<_>>()?,
        expires_at: value.get_expires_at(),
        state: match value.get_state()? {
            wire::State::Starting => "starting",
            wire::State::Ready => "ready",
            wire::State::Stopping => "stopping",
            wire::State::Failed => "failed",
        },
        reason: (!reason.is_empty()).then(|| reason.to_owned()),
    })
}
