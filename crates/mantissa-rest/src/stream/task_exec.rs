//! WebSocket streams for attach, exec, and sandbox terminals.

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use base64::{Engine, engine::general_purpose::STANDARD};
use capnp_rpc::new_client;
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use mantissa_client::tasks;
use mantissa_protocol::task::{
    TaskLogStream, task_attach_session, task_exec_session, task_log_sink,
};
use serde::{Deserialize, Serialize};
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{mpsc, mpsc::error::SendTimeoutError, oneshot};
use tokio::time::timeout;
use utoipa::ToSchema;

/// Bounded event buffer between Cap'n Proto streams and WebSocket writers.
pub const TASK_INTERACTIVE_EVENT_BUFFER: usize = 16;

/// Bound a stalled write in either direction without limiting idle sessions.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// One stdin/control message sent from the WebSocket handler to the worker.
#[derive(Debug, PartialEq, Eq)]
pub enum TaskInteractiveInput {
    Data(Vec<u8>),
    Resize { width: u16, height: u16 },
    CloseInput,
}

/// One JSON message accepted from REST WebSocket clients.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TaskInteractiveClientMessage {
    Input {
        data_base64: String,
    },
    /// Resize an exec terminal in columns and rows while stdin is open.
    Resize {
        #[schema(minimum = 1, maximum = 65535)]
        width: u16,
        #[schema(minimum = 1, maximum = 65535)]
        height: u16,
    },
    CloseInput,
}

/// One JSON event emitted to REST WebSocket clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TaskInteractiveEvent {
    /// Service exec identifies its selected task before sending command output.
    SelectedTask {
        id: String,
        template: String,
        replica: u16,
    },
    Frame {
        stream: String,
        data_base64: String,
    },
    Result {
        has_exit_code: bool,
        exit_code: Option<i32>,
    },
    End,
    Error {
        message: String,
    },
}

impl TaskInteractiveEvent {
    /// Converts one protocol log frame into the stable WebSocket event shape.
    pub fn frame(stream: TaskLogStream, data: Vec<u8>) -> Self {
        Self::Frame {
            stream: stream_label(stream).to_string(),
            data_base64: STANDARD.encode(data),
        }
    }

    /// Converts one exec result into the stable WebSocket event shape.
    pub fn result(exit_code: Option<i32>) -> Self {
        Self::Result {
            has_exit_code: exit_code.is_some(),
            exit_code,
        }
    }

    /// Converts one streaming failure into an in-band WebSocket event.
    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
        }
    }

    /// Serializes this event as one JSON text message.
    pub fn into_json_text(self) -> String {
        serde_json::to_string(&self).unwrap_or_else(|_| {
            "{\"type\":\"error\",\"message\":\"failed to encode task stream event\"}".to_string()
        })
    }
}

/// Worker-owned task stream session exposed to WebSocket route handlers.
pub struct TaskInteractiveSession {
    input: mpsc::Sender<TaskInteractiveInput>,
    events: mpsc::Receiver<TaskInteractiveEvent>,
    disconnect: oneshot::Sender<()>,
    requires_result: bool,
}

impl TaskInteractiveSession {
    /// Keep the RPC session alive until the WebSocket finishes sending output.
    /// A disconnect must also cancel any blocked input or pending RPC.
    fn start<Session: 'static>(
        requires_result: bool,
        run: impl AsyncFnOnce(
            mpsc::Receiver<TaskInteractiveInput>,
            mpsc::Sender<TaskInteractiveEvent>,
        ) -> anyhow::Result<Session>
        + 'static,
    ) -> Self {
        let (events_tx, events) = mpsc::channel(TASK_INTERACTIVE_EVENT_BUFFER);
        let (input, input_rx) = mpsc::channel(TASK_INTERACTIVE_EVENT_BUFFER);
        let (disconnect, mut disconnected) = oneshot::channel();

        tokio::task::spawn_local(async move {
            let result = tokio::select! {
                biased;
                _ = &mut disconnected => return,
                result = run(input_rx, events_tx.clone()) => result,
            };

            match result {
                Ok(session) => {
                    // Let the queue close if the remote output sink disappears.
                    drop(events_tx);

                    // The exit result can arrive before the last output frame.
                    // Releasing the session early would cancel the pending end marker.
                    let _ = disconnected.await;
                    drop(session);
                }
                Err(error) => {
                    let _ = events_tx
                        .send(TaskInteractiveEvent::error(error.to_string()))
                        .await;
                }
            }
        });

        Self {
            input,
            events,
            disconnect,
            requires_result,
        }
    }

    /// Keep an attachment alive through the last output frame. Only an explicit
    /// close_input message may send EOF to the running task.
    pub(crate) fn attach(
        open: impl AsyncFnOnce(task_log_sink::Client) -> anyhow::Result<task_attach_session::Client>
        + 'static,
    ) -> Self {
        Self::start(false, async move |input, events| {
            let session = open(new_task_interactive_sink(events)).await?;
            let stdin = tasks::TaskInput::for_attach(&session).await?;
            forward_input(stdin, input).await?;

            Ok(session)
        })
    }

    /// Forward terminal input until the process exits, even when a write is blocked.
    pub(crate) fn exec(
        open: impl AsyncFnOnce(task_log_sink::Client) -> anyhow::Result<task_exec_session::Client>
        + 'static,
    ) -> Self {
        Self::start(true, async move |input, events| {
            let session = open(new_task_interactive_sink(events.clone())).await?;
            let stdin = tasks::TaskInput::for_exec(&session).await?;

            // EOF can leave the command running. Only an input error ends the wait early.
            let result = tokio::select! {
                result = tasks::wait_exec_result(&session) => result?,
                Err(error) = forward_input(stdin, input) => return Err(error),
            };

            let _ = events
                .send(TaskInteractiveEvent::result(result.exit_code))
                .await;

            Ok(session)
        })
    }

    /// Relay both directions independently so a blocked output write cannot
    /// prevent a terminal interrupt or disconnect from reaching the worker.
    pub(crate) async fn serve(
        self,
        socket: WebSocket,
        initial_event: Option<TaskInteractiveEvent>,
    ) {
        let (mut output, input) = socket.split();
        let (errors, invalid) = mpsc::channel(1);

        let writer = write_events(
            &mut output,
            self.events,
            invalid,
            initial_event,
            self.requires_result,
        );
        let close = tokio::select! {
            frame = read_input(input, self.input, errors) => frame,
            result = writer => {
                if result.is_err() {
                    return;
                }

                None
            }
        };

        // Release the runtime before a stalled close handshake can delay cleanup.
        let _ = self.disconnect.send(());

        if let Some(frame) = close {
            let _ = timeout(WRITE_TIMEOUT, output.send(Message::Close(Some(frame)))).await;
        } else {
            // Axum already queued a reply if the peer initiated the handshake.
            let _ = timeout(WRITE_TIMEOUT, output.close()).await;
        }
    }
}

/// Deliver the selected service replica first. Exec sessions can receive the
/// exit result and the last output marker in either order.
async fn write_events(
    output: &mut SplitSink<WebSocket, Message>,
    mut events: mpsc::Receiver<TaskInteractiveEvent>,
    mut invalid: mpsc::Receiver<String>,
    initial_event: Option<TaskInteractiveEvent>,
    requires_result: bool,
) -> anyhow::Result<()> {
    if let Some(event) = initial_event {
        send_event(output, event).await?;
    }

    let mut end_seen = false;
    let mut result_seen = !requires_result;

    loop {
        let event = tokio::select! {
            // A malformed client message is recoverable. A worker error is final.
            Some(error) = invalid.recv() => {
                send_event(output, TaskInteractiveEvent::error(error)).await?;
                continue;
            }
            event = events.recv() => event,
        };

        let Some(event) = event else {
            return Ok(());
        };

        end_seen |= matches!(event, TaskInteractiveEvent::End);
        result_seen |= matches!(event, TaskInteractiveEvent::Result { .. });
        let failed = matches!(event, TaskInteractiveEvent::Error { .. });

        send_event(output, event).await?;

        if failed || (end_seen && result_seen) {
            return Ok(());
        }
    }
}

/// Bound a single write so an idle terminal can stay open indefinitely.
async fn send_event(
    output: &mut SplitSink<WebSocket, Message>,
    event: TaskInteractiveEvent,
) -> anyhow::Result<()> {
    let message = Message::text(event.into_json_text());
    timeout(WRITE_TIMEOUT, output.send(message)).await??;
    Ok(())
}

/// Keep client messages in order. A disconnect can sit behind unread input on
/// the same socket, so a full worker queue must never block the reader forever.
async fn read_input(
    mut socket: SplitStream<WebSocket>,
    input: mpsc::Sender<TaskInteractiveInput>,
    errors: mpsc::Sender<String>,
) -> Option<CloseFrame> {
    while let Some(Ok(message)) = socket.next().await {
        let event = match message {
            Message::Text(text) => decode_client_message(text.as_str()),
            Message::Binary(bytes) => Ok(TaskInteractiveInput::Data(bytes.to_vec())),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => break,
        };

        match event {
            Ok(event) => {
                // A command may exit before reading the last keystroke. A closed
                // input queue must still let the writer deliver its exit status.
                if let Err(SendTimeoutError::Timeout(_)) =
                    input.send_timeout(event, WRITE_TIMEOUT).await
                {
                    return Some(CloseFrame {
                        code: close_code::AGAIN,
                        reason: "runtime stopped reading input".into(),
                    });
                }
            }
            Err(error) => {
                if errors.send(error).await.is_err() {
                    break;
                }
            }
        }
    }

    None
}

/// Keep keystrokes, resizes and EOF in order on a single input stream.
/// A disconnected WebSocket releases the session without sending EOF.
async fn forward_input(
    stdin: tasks::TaskInput,
    mut input: mpsc::Receiver<TaskInteractiveInput>,
) -> anyhow::Result<()> {
    while let Some(event) = input.recv().await {
        match event {
            TaskInteractiveInput::Data(bytes) => stdin.push(&bytes).await?,
            TaskInteractiveInput::Resize { width, height } => stdin.resize(width, height).await?,
            TaskInteractiveInput::CloseInput => return stdin.close().await,
        }
    }

    Ok(())
}

/// Parses one JSON client text message into a worker input event.
pub fn decode_client_message(message: &str) -> Result<TaskInteractiveInput, String> {
    match serde_json::from_str::<TaskInteractiveClientMessage>(message)
        .map_err(|error| format!("invalid task stream message: {error}"))?
    {
        TaskInteractiveClientMessage::Input { data_base64 } => STANDARD
            .decode(data_base64)
            .map(TaskInteractiveInput::Data)
            .map_err(|error| format!("invalid data_base64: {error}")),
        TaskInteractiveClientMessage::Resize { width, height } => {
            if width == 0 || height == 0 {
                return Err("terminal dimensions must be positive".into());
            }

            Ok(TaskInteractiveInput::Resize { width, height })
        }
        TaskInteractiveClientMessage::CloseInput => Ok(TaskInteractiveInput::CloseInput),
    }
}

/// Builds a Cap'n Proto sink client that forwards frames into a WebSocket event channel.
fn new_task_interactive_sink(events: mpsc::Sender<TaskInteractiveEvent>) -> task_log_sink::Client {
    new_client(RestTaskInteractiveSink { events })
}

/// Cap'n Proto task sink backed by a bounded WebSocket event channel.
struct RestTaskInteractiveSink {
    events: mpsc::Sender<TaskInteractiveEvent>,
}

impl task_log_sink::Server for RestTaskInteractiveSink {
    /// Pushes one Cap'n Proto frame into the WebSocket event channel.
    async fn push_frame(
        self: Rc<Self>,
        params: task_log_sink::PushFrameParams,
    ) -> Result<(), capnp::Error> {
        let frame = params.get()?.get_frame()?;
        let stream = frame
            .get_stream()
            .map_err(|_| capnp::Error::failed("unknown task log stream".to_string()))?;
        let data = frame.get_data()?.to_owned();
        self.events
            .send(TaskInteractiveEvent::frame(stream, data))
            .await
            .map_err(|_| capnp::Error::failed("REST task stream closed".to_string()))
    }

    /// Forwards the Cap'n Proto end marker to the WebSocket event channel.
    async fn end(
        self: Rc<Self>,
        _params: task_log_sink::EndParams,
        _results: task_log_sink::EndResults,
    ) -> Result<(), capnp::Error> {
        self.events
            .send(TaskInteractiveEvent::End)
            .await
            .map_err(|_| capnp::Error::failed("REST task stream closed".to_string()))
    }
}

/// Returns the stable REST label for a protocol task log stream.
fn stream_label(stream: TaskLogStream) -> &'static str {
    match stream {
        TaskLogStream::Stdout => "stdout",
        TaskLogStream::Stderr => "stderr",
        TaskLogStream::Console => "console",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_client_message_decodes_base64_input() {
        let input = decode_client_message(r#"{"type":"input","data_base64":"aGVsbG8="}"#).unwrap();
        assert_eq!(input, TaskInteractiveInput::Data(b"hello".to_vec()));
    }

    #[test]
    fn websocket_event_encodes_result() {
        let text = TaskInteractiveEvent::result(Some(7)).into_json_text();
        assert_eq!(
            text,
            "{\"type\":\"result\",\"has_exit_code\":true,\"exit_code\":7}"
        );
    }
}
