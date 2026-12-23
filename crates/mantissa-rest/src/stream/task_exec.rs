//! WebSocket streams for attach, exec, and sandbox terminals.

use axum::extract::ws::{Message, WebSocket};
use base64::{Engine, engine::general_purpose::STANDARD};
use capnp_rpc::new_client;
use mantissa_client::tasks;
use mantissa_protocol::task::{TaskLogStream, task_exec_session, task_log_sink};
use serde::{Deserialize, Serialize};
use std::rc::Rc;
use tokio::sync::mpsc;
use utoipa::ToSchema;

/// Bounded event buffer between Cap'n Proto streams and WebSocket writers.
pub const TASK_INTERACTIVE_EVENT_BUFFER: usize = 16;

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
    requires_result: bool,
}

impl TaskInteractiveSession {
    /// Builds one bidirectional stream session around bounded channels.
    pub fn new(
        input: mpsc::Sender<TaskInteractiveInput>,
        events: mpsc::Receiver<TaskInteractiveEvent>,
        requires_result: bool,
    ) -> Self {
        Self {
            input,
            events,
            requires_result,
        }
    }

    /// Keep the exec capability on the RPC thread until the command exits or
    /// the WebSocket closes, even when a write or the exit wait is blocked.
    pub(crate) fn exec(
        open: impl AsyncFnOnce(task_log_sink::Client) -> anyhow::Result<task_exec_session::Client>
        + 'static,
    ) -> Self {
        let (events_tx, events_rx) = mpsc::channel(TASK_INTERACTIVE_EVENT_BUFFER);
        let (input_tx, input_rx) = mpsc::channel(TASK_INTERACTIVE_EVENT_BUFFER);

        tokio::task::spawn_local(async move {
            let run = async {
                let session = open(new_task_interactive_sink(events_tx.clone())).await?;
                let wait = tasks::wait_exec_result(&session);
                tokio::pin!(wait);

                tokio::select! {
                    result = &mut wait => result,
                    input = forward_exec_input(&session, input_rx) => {
                        input?;
                        wait.await
                    }
                }
            };

            let result = tokio::select! {
                biased;
                _ = events_tx.closed() => return,
                result = run => result,
            };

            let event = match result {
                Ok(result) => TaskInteractiveEvent::result(result.exit_code),
                Err(error) => TaskInteractiveEvent::error(error.to_string()),
            };

            let _ = events_tx.send(event).await;
        });

        Self::new(input_tx, events_rx, true)
    }

    /// Stream one authenticated connection until both output and the command
    /// result arrive. Service exec identifies the selected replica first.
    pub(crate) async fn serve(
        mut self,
        mut socket: WebSocket,
        initial_event: Option<TaskInteractiveEvent>,
    ) {
        if let Some(event) = initial_event
            && socket
                .send(Message::text(event.into_json_text()))
                .await
                .is_err()
        {
            return;
        }

        let mut pending = None;
        let mut end_seen = false;
        let mut result_seen = !self.requires_result;

        loop {
            tokio::select! {
                event = self.events.recv() => {
                    let Some(event) = event else {
                        break;
                    };

                    end_seen |= matches!(event, TaskInteractiveEvent::End);
                    result_seen |= matches!(event, TaskInteractiveEvent::Result { .. });
                    let failed = matches!(event, TaskInteractiveEvent::Error { .. });

                    if socket.send(Message::text(event.into_json_text())).await.is_err() {
                        return;
                    }
                    if failed || (end_seen && result_seen) {
                        break;
                    }
                }

                // Keep draining output while a command is too busy to read stdin.
                permit = self.input.reserve(), if pending.is_some() => {
                    // The command can exit while the last keystroke is in flight.
                    // Keep reading its result if the worker has already closed stdin.
                    if let (Ok(permit), Some(message)) = (permit, pending.take()) {
                        permit.send(message);
                    }
                }
                message = socket.recv(), if pending.is_none() => {
                    let event = match message {
                        Some(Ok(Message::Text(text))) => decode_client_message(text.as_str()),
                        Some(Ok(Message::Binary(bytes))) => Ok(TaskInteractiveInput::Data(bytes.to_vec())),
                        Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    };

                    match event {
                        Ok(input) => pending = Some(input),
                        Err(message) => {
                            let error = TaskInteractiveEvent::error(message);
                            if socket.send(Message::text(error.into_json_text())).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        }

        let _ = socket.send(Message::Close(None)).await;
    }
}

/// Preserve the order of WebSocket writes and terminal resizes through EOF.
async fn forward_exec_input(
    session: &task_exec_session::Client,
    mut input: mpsc::Receiver<TaskInteractiveInput>,
) -> anyhow::Result<()> {
    while let Some(event) = input.recv().await {
        match event {
            TaskInteractiveInput::Data(bytes) => {
                tasks::exec::push_input(session, &bytes).await?;
            }
            TaskInteractiveInput::Resize { width, height } => {
                tasks::exec::resize(session, width, height).await?;
            }
            TaskInteractiveInput::CloseInput => {
                session.close_input_request().send().promise.await?;
                break;
            }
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
pub fn new_task_interactive_sink(
    events: mpsc::Sender<TaskInteractiveEvent>,
) -> task_log_sink::Client {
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
