use crate::{
    config::ClientConfig,
    connection,
    error::{ClientError, ClientErrorKind},
};
use anyhow::{Context, Result, ensure};
use capnp::capability::Response;
use mantissa_protocol::task::{task, task_inspect_result, task_spec};
use mantissa_protocol::workload::execution_metadata;
use mantissa_sandbox_policy::RuntimeSandboxPolicy;
use serde::Serialize;

/// Saved artifacts, node assignment, and workload-local sandbox permissions for task inspection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TaskExecutionMetadata {
    pub backend_kind: Option<String>,
    pub architecture: Option<String>,
    pub image_digest: Option<String>,
    pub image_manifest_digest: Option<String>,
    pub boot_bundle_reference: Option<String>,
    pub boot_manifest_digest: Option<String>,
    pub preparation_format: Option<u32>,
    pub sandbox_policy: Option<RuntimeSandboxPolicy>,
}

impl TaskExecutionMetadata {
    /// Shows the selected manifests and the policy the workload manager uses for launch.
    pub fn from_spec(spec: task_spec::Reader<'_>) -> capnp::Result<Option<Self>> {
        Self::from_reader(spec.get_execution_metadata()?)
    }

    /// Reads the accepted artifacts and policy from a workload or its controller template.
    pub fn from_reader(metadata: execution_metadata::Reader<'_>) -> capnp::Result<Option<Self>> {
        if !metadata.has_assignment() && !metadata.has_resolved() && !metadata.has_sandbox_policy()
        {
            return Ok(None);
        }

        let mut execution = Self::default();
        let mut policy = None;
        if metadata.has_resolved() {
            let resolved = metadata.get_resolved()?;
            execution.image_digest = optional_text(resolved.get_image_digest()?)?;
            execution.boot_bundle_reference = optional_text(resolved.get_boot_bundle_reference()?)?;
            execution.preparation_format = Some(resolved.get_preparation_format());
            if resolved.has_sandbox_policy() {
                policy = Some(resolved.get_sandbox_policy()?);
            }
        }

        if metadata.has_assignment() {
            let assignment = metadata.get_assignment()?;
            execution.backend_kind = optional_text(assignment.get_contract()?.get_backend_kind()?)?;
            if assignment.has_platform() {
                let platform = assignment.get_platform()?;
                execution.architecture = optional_text(platform.get_architecture()?)?;
                execution.image_manifest_digest =
                    optional_text(platform.get_image_manifest_digest()?)?;
                execution.boot_manifest_digest =
                    optional_text(platform.get_boot_manifest_digest()?)?;
            }
        }

        if policy.is_none() && metadata.has_sandbox_policy() {
            policy = Some(metadata.get_sandbox_policy()?);
        }
        execution.sandbox_policy = policy
            .map(mantissa_sandbox_policy::wire::read_policy)
            .transpose()?;

        Ok(Some(execution))
    }
}

/// Treats an unset artifact digest or backend identifier as absent.
fn optional_text(value: capnp::text::Reader<'_>) -> capnp::Result<Option<String>> {
    let value = value.to_str()?;

    Ok((!value.is_empty()).then(|| value.to_owned()))
}

/// Retains one complete task snapshot for CLI rendering and REST serialization.
pub struct TaskInspection {
    response: Response<task::inspect_results::Owned>,
}

impl TaskInspection {
    /// Borrows the inspected configuration and lifecycle diagnostics from the same response.
    pub fn spec(&self) -> Result<task_spec::Reader<'_>> {
        match self.response.get()?.get_result()?.which()? {
            task_inspect_result::Which::Spec(spec) => Ok(spec?),
            _ => anyhow::bail!("task inspection response does not contain a task"),
        }
    }
}

/// Resolves a UUID, exact name, or unique UUID prefix without fetching the task list to the client.
pub async fn inspect(cfg: &ClientConfig, selector: &str) -> Result<TaskInspection> {
    let selector = selector.trim();
    ensure!(
        !selector.is_empty(),
        ClientError::new(
            ClientErrorKind::InvalidRequest,
            "task selector must not be empty"
        )
    );

    let session = connection::get_local_session(cfg).await?;
    let task = session.get_task_request().send().pipeline.get_task();
    let mut request = task.inspect_request();
    request.get().set_selector(selector);

    let response = request
        .send()
        .promise
        .await
        .with_context(|| format!("could not inspect task '{selector}'"))?;
    match response.get()?.get_result()?.which()? {
        task_inspect_result::Which::Spec(spec) => {
            spec?;
        }
        task_inspect_result::Which::NotFound(()) => {
            return Err(ClientError::new(
                ClientErrorKind::NotFound,
                format!("task '{selector}' not found"),
            )
            .into());
        }
        task_inspect_result::Which::Ambiguous(()) => {
            return Err(ClientError::new(
                ClientErrorKind::Conflict,
                format!("task selector '{selector}' is ambiguous: use a full UUID"),
            )
            .into());
        }
    }

    Ok(TaskInspection { response })
}

/// Separates terminal exit codes from the task protocol's lifecycle label.
pub fn state_and_exit_code(state: &str) -> (&str, Option<i32>) {
    if let Some(code) = state.strip_prefix("exited:")
        && let Ok(code) = code.parse()
    {
        ("exited", Some(code))
    } else {
        (state, None)
    }
}
