//! Authenticated access to standalone workspaces through the local daemon.

use super::worker_error_to_rest;
use crate::auth::RestAuth;
use crate::error::RestError;
use crate::extract::{RestJson, RestQuery};
use crate::state::AppState;
use crate::stream::task_exec::{TaskInteractiveEvent, TaskInteractiveSession};
use axum::Json;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use mantissa_client::sandboxes::{
    self, Code, CreateSandbox, ExecInput, Sandbox, SandboxError, SandboxPage,
};
use mantissa_protocol::task::{TaskLogStream, task_log_sink};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::rc::Rc;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

const STREAM_LIMIT: usize = 1024 * 1024;

/// Keep protocol error codes stable when translating them to HTTP.
pub(super) fn rest_error(error: SandboxError) -> RestError {
    let (status, code) = match error.code {
        Code::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
        Code::RequestConflict => (StatusCode::CONFLICT, "request_conflict"),
        Code::NoCapacity => (StatusCode::SERVICE_UNAVAILABLE, "no_capacity"),
        Code::AdmissionUnknown => (StatusCode::SERVICE_UNAVAILABLE, "admission_unknown"),
        Code::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        Code::NotReady => (StatusCode::CONFLICT, "not_ready"),
        Code::Gone => (StatusCode::GONE, "gone"),
        Code::WorkerUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "worker_unavailable"),
        Code::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };

    RestError::new(status, code, error.message)
}

/// Create one workspace or recover its assignment on the same daemon.
#[utoipa::path(post, path = "/v1/sandboxes", tag = "sandboxes", request_body = CreateSandbox,
    responses(
        (status = 201, description = "Worker confirmed the assignment.", body = Sandbox),
        (status = 200, description = "Recovered an existing assignment.", body = Sandbox),
        (status = 409, description = "Request ID already used with different parameters."),
        (status = 503, description = "No capacity or assignment still unconfirmed.")
    )
)]
pub async fn create(
    State(state): State<AppState>,
    _auth: RestAuth,
    RestJson(request): RestJson<CreateSandbox>,
) -> Result<(StatusCode, Json<Sandbox>), RestError> {
    let (sandbox, replayed) = state
        .client()
        .sandbox(move |client| async move { sandboxes::create(&client, &request).await })
        .await
        .map_err(worker_error_to_rest)?;

    let status = if replayed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(sandbox)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    after: Option<Uuid>,
    limit: Option<u16>,
}

/// List a page of the local replicated view. Results can lag worker state.
#[utoipa::path(get, path = "/v1/sandboxes", tag = "sandboxes",
    params(("after" = Option<Uuid>, Query), ("limit" = Option<u16>, Query)),
    responses((status = 200, description = "Sandboxes ordered by UUID.", body = SandboxPage))
)]
pub async fn list(
    State(state): State<AppState>,
    _auth: RestAuth,
    RestQuery(page): RestQuery<Page>,
) -> Result<Json<SandboxPage>, RestError> {
    let limit = page.limit.unwrap_or(100);
    if !(1..=500).contains(&limit) {
        return Err(RestError::bad_request("limit must be between 1 and 500"));
    }

    state
        .client()
        .sandbox(move |client| async move { sandboxes::list(&client, page.after, limit).await })
        .await
        .map(Json)
        .map_err(worker_error_to_rest)
}

/// Inspect the assigned worker's copy of this sandbox.
#[utoipa::path(get, path = "/v1/sandboxes/{id}", tag = "sandboxes",
    params(("id" = Uuid, Path)),
    responses((status = 200, description = "Worker state.", body = Sandbox))
)]
pub async fn inspect(
    State(state): State<AppState>,
    _auth: RestAuth,
    Path(id): Path<Uuid>,
) -> Result<Json<Sandbox>, RestError> {
    state
        .client()
        .sandbox(move |client| async move { sandboxes::inspect(&client, id).await })
        .await
        .map(Json)
        .map_err(worker_error_to_rest)
}

/// Stop all commands and release the sandbox's private files and reservation.
#[utoipa::path(post, path = "/v1/sandboxes/{id}/terminate", tag = "sandboxes",
    params(("id" = Uuid, Path)),
    responses(
        (status = 202, description = "Cleanup requested.", body = Sandbox),
        (status = 204, description = "Already removed.")
    )
)]
pub async fn terminate(
    State(state): State<AppState>,
    _auth: RestAuth,
    Path(id): Path<Uuid>,
) -> Result<Response, RestError> {
    let result = state
        .client()
        .sandbox(move |client| async move { sandboxes::terminate(&client, id).await })
        .await
        .map_err(worker_error_to_rest)?;

    Ok(match result {
        Some(item) => (StatusCode::ACCEPTED, Json(item)).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SandboxCommand {
    command: Vec<String>,
    stdin_base64: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct SandboxOutput {
    exit_code: Option<i32>,
    stdout_base64: String,
    stderr_base64: String,
    truncated: bool,
}

/// Run a command once. A nonzero exit is a command result.
#[utoipa::path(post, path = "/v1/sandboxes/{id}/exec", tag = "sandboxes",
    params(("id" = Uuid, Path)), request_body = SandboxCommand,
    responses(
        (status = 200, description = "At most 1 MiB across both output streams.", body = SandboxOutput),
        (status = 409, description = "Sandbox is not ready.")
    )
)]
pub async fn exec(
    State(state): State<AppState>,
    _auth: RestAuth,
    Path(id): Path<Uuid>,
    RestJson(request): RestJson<SandboxCommand>,
) -> Result<Json<SandboxOutput>, RestError> {
    let input = decode_input(request.stdin_base64.as_deref().unwrap_or_default())?;

    state
        .client()
        .sandbox(move |client| run_command(client, id, request.command, input))
        .await
        .map(Json)
        .map_err(worker_error_to_rest)
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct TerminalQuery {
    /// Shell executable in the image.
    #[param(default = "/bin/sh")]
    shell: Option<String>,
    /// Initial width in columns.
    #[param(default = 80, minimum = 1, maximum = 65535)]
    width: Option<u16>,
    /// Initial height in rows.
    #[param(default = 24, minimum = 1, maximum = 65535)]
    height: Option<u16>,
}

/// Start a shell only once the authenticated client has upgraded to a WebSocket.
#[utoipa::path(get, path = "/v1/sandboxes/{id}/terminal", tag = "sandboxes",
    params(("id" = Uuid, Path), TerminalQuery),
    responses((status = 101, description = "Send binary input or TaskInteractiveClientMessage JSON, including resize. The worker streams console output and the command result.", body = TaskInteractiveEvent))
)]
pub async fn terminal(
    State(state): State<AppState>,
    _auth: RestAuth,
    Path(id): Path<Uuid>,
    RestQuery(query): RestQuery<TerminalQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, RestError> {
    let width = query.width.unwrap_or(80);
    let height = query.height.unwrap_or(24);
    if width == 0 || height == 0 {
        return Err(RestError::bad_request(
            "terminal dimensions must be positive",
        ));
    }

    let shell = query.shell.unwrap_or_else(|| "/bin/sh".into());
    if shell.trim().is_empty() || shell.contains('\0') {
        return Err(RestError::bad_request("expected a shell executable"));
    }

    let input = ExecInput::Terminal { width, height };
    Ok(ws
        .max_message_size(64 * 1024)
        .on_upgrade(move |mut socket| async move {
            let session = state
                .client()
                .sandbox(move |client| async move {
                    Ok(TaskInteractiveSession::exec(async move |sink| {
                        sandboxes::exec(&client, id, &[shell], input, sink).await
                    }))
                })
                .await;

            match session {
                Ok(session) => session.serve(socket, None).await,
                Err(error) => {
                    let event = TaskInteractiveEvent::error(error.to_string());
                    let _ = socket.send(Message::text(event.into_json_text())).await;
                }
            }
        }))
}

/// Capture output on the RPC thread until the worker reports the command's exit.
/// A command can finish before reading its entire input.
async fn run_command(
    client: mantissa_protocol::sandboxes_capnp::sandboxes::Client,
    id: Uuid,
    command: Vec<String>,
    input: Vec<u8>,
) -> anyhow::Result<SandboxOutput> {
    let output = Rc::new(RefCell::new(Capture::default()));
    let sink = capnp_rpc::new_client(OutputSink(output.clone()));
    let mode = if input.is_empty() {
        ExecInput::Closed
    } else {
        ExecInput::Stdin
    };
    let session = sandboxes::exec(&client, id, &command, mode, sink).await?;

    let wait = mantissa_client::tasks::wait_exec_result(&session);
    tokio::pin!(wait);

    let result = tokio::select! {
        result = &mut wait => result,
        sent = send_input(&session, &input), if !input.is_empty() => {
            sent.map_err(|error| anyhow::anyhow!("sandbox command outcome unknown after input failure: {error}"))?;
            wait.await
        }
    }.map_err(|error| anyhow::anyhow!("sandbox command outcome unknown: {error}"))?;

    let capture = output.borrow();
    Ok(SandboxOutput {
        exit_code: result.exit_code,
        stdout_base64: STANDARD.encode(&capture.stdout),
        stderr_base64: STANDARD.encode(&capture.stderr),
        truncated: capture.truncated,
    })
}

/// Close stdin after the last frame so commands waiting for EOF can complete.
async fn send_input(
    session: &mantissa_protocol::task::task_exec_session::Client,
    input: &[u8],
) -> anyhow::Result<()> {
    mantissa_client::tasks::exec::push_input(session, input).await?;
    session.close_input_request().send().promise.await?;
    Ok(())
}

/// Validate binary input before opening an exec session with side effects.
fn decode_input(encoded: &str) -> Result<Vec<u8>, RestError> {
    let input = STANDARD
        .decode(encoded)
        .map_err(|_| RestError::bad_request("stdin_base64 must contain valid base64"))?;
    if input.len() > STREAM_LIMIT {
        return Err(RestError::bad_request("decoded stdin exceeds 1 MiB"));
    }

    Ok(input)
}

#[derive(Default)]
struct Capture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

impl Capture {
    /// Drain every frame while bounding retained bytes across both streams.
    fn append(&mut self, stream: TaskLogStream, data: &[u8]) {
        let remaining = STREAM_LIMIT - self.stdout.len() - self.stderr.len();
        let target = match stream {
            TaskLogStream::Stderr => &mut self.stderr,
            TaskLogStream::Stdout | TaskLogStream::Console => &mut self.stdout,
        };

        target.extend_from_slice(&data[..remaining.min(data.len())]);
        self.truncated |= data.len() > remaining;
    }
}

struct OutputSink(Rc<RefCell<Capture>>);

impl task_log_sink::Server for OutputSink {
    /// Preserve command bytes without assuming UTF-8.
    async fn push_frame(
        self: Rc<Self>,
        params: task_log_sink::PushFrameParams,
    ) -> Result<(), capnp::Error> {
        let frame = params.get()?.get_frame()?;
        self.0
            .borrow_mut()
            .append(frame.get_stream()?, frame.get_data()?);
        Ok(())
    }

    /// The exec result already waits for all output frames to be acknowledged.
    async fn end(
        self: Rc<Self>,
        _: task_log_sink::EndParams,
        _: task_log_sink::EndResults,
    ) -> Result<(), capnp::Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full stdout buffer must leave only the remaining space for stderr.
    #[test]
    fn output_budget_is_shared() {
        let mut capture = Capture::default();
        capture.append(TaskLogStream::Stdout, &vec![0; STREAM_LIMIT - 1]);
        capture.append(TaskLogStream::Stderr, &[255, 254]);
        capture.append(TaskLogStream::Stdout, b"still draining");

        assert_eq!(capture.stdout.len(), STREAM_LIMIT - 1);
        assert_eq!(capture.stderr, [255]);
        assert!(capture.truncated);
    }

    /// Limit decoded bytes so binary input at the boundary remains valid.
    #[test]
    fn input_budget_counts_decoded_bytes() {
        let input = vec![255; STREAM_LIMIT];

        assert_eq!(decode_input(&STANDARD.encode(&input)).unwrap(), input);
        assert!(decode_input(&STANDARD.encode(vec![0; STREAM_LIMIT + 1])).is_err());
        assert!(decode_input("invalid!").is_err());
    }
}
