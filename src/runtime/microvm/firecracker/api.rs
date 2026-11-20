use std::path::Path;
use std::time::Duration;

use futures::TryStreamExt;
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;

use crate::runtime::types::{RuntimeError, RuntimeResult};

const MAX_RESPONSE_BYTES: usize = 4096;
const MAX_FAULT_CHARS: usize = 512;

/// Bounded HTTP over the private VMM socket, separate from the guest's vsock endpoint.
pub(super) struct Api {
    client: Client,
}

#[derive(Deserialize)]
pub(super) struct InstanceInfo {
    pub id: String,
    pub state: String,
    pub vmm_version: String,
}

#[derive(Deserialize)]
struct Fault {
    fault_message: String,
}

impl Api {
    /// Uses the existing Rust HTTP client without a proxy, redirect, or shell command.
    pub(super) fn new(socket: &Path) -> RuntimeResult<Self> {
        let client = Client::builder()
            .unix_socket(socket.to_path_buf())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .pool_max_idle_per_host(1)
            .build()
            .map_err(|error| failure("open API client", error))?;

        Ok(Self { client })
    }

    /// Confirms which VMM owns the socket before configuration or start is retried.
    pub(super) async fn inspect(&self) -> RuntimeResult<InstanceInfo> {
        let bytes = self.request(Method::GET, "/", None).await?;

        serde_json::from_slice(&bytes).map_err(|error| failure("decode instance state", error))
    }

    /// Sends only VMM settings. Decrypted application configuration travels over guest RPC.
    pub(super) async fn put(&self, path: &str, value: &serde_json::Value) -> RuntimeResult<()> {
        let bytes =
            serde_json::to_vec(value).map_err(|error| failure("encode API settings", error))?;
        self.request(Method::PUT, path, Some(bytes)).await?;

        Ok(())
    }

    /// Bounds both successful responses and VMM error bodies before buffering them.
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> RuntimeResult<Vec<u8>> {
        let mut request = self
            .client
            .request(method, format!("http://localhost{path}"));

        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }

        let response = request.send().await.map_err(|error| failure(path, error))?;
        let status = response.status();
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();

        while let Some(chunk) = stream
            .try_next()
            .await
            .map_err(|error| failure(path, error))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(failure(path, "API response exceeds its byte limit"));
            }

            bytes.extend_from_slice(&chunk);
        }

        if status != StatusCode::OK && status != StatusCode::NO_CONTENT {
            return Err(rejection(path, status, &bytes));
        }

        Ok(bytes)
    }
}

/// Keeps a bounded VMM fault for inspection without exposing the raw HTTP response.
fn rejection(path: &str, status: StatusCode, body: &[u8]) -> RuntimeError {
    let reason = serde_json::from_slice::<Fault>(body)
        .map(|fault| {
            fault
                .fault_message
                .chars()
                .take(MAX_FAULT_CHARS)
                .map(|character| {
                    if character.is_control() || character.is_whitespace() {
                        ' '
                    } else {
                        character
                    }
                })
                .collect::<String>()
        })
        .unwrap_or_default();

    let reason = reason.trim();
    let message = if reason.is_empty() {
        format!("Firecracker {path}: HTTP {status}")
    } else {
        format!("Firecracker {path}: {reason}")
    };

    RuntimeError::backend(Some(status.as_u16()), message)
}

/// Keeps transport failures associated with their VMM operation.
fn failure(operation: &str, error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::OperationFailed(format!("Firecracker {operation}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keeps the fault useful for inspection while ignoring other response fields and controls.
    #[test]
    fn firecracker_api_reports_only_the_bounded_fault_message() {
        let detail = "kernel cannot be opened";
        let long_suffix = "x".repeat(MAX_FAULT_CHARS * 2);
        let body = serde_json::json!({
            "fault_message": format!("{detail}\n{long_suffix}"),
            "settings": "unrelated response field",
        });

        let error = rejection(
            "/boot-source",
            StatusCode::BAD_REQUEST,
            body.to_string().as_bytes(),
        );

        let suffix = "x".repeat(MAX_FAULT_CHARS - detail.len() - 1);
        assert_eq!(
            error,
            RuntimeError::backend(
                Some(400),
                format!("Firecracker /boot-source: {detail} {suffix}")
            )
        );
    }

    /// Keeps the failed operation visible when the body has no recognized fault.
    #[test]
    fn firecracker_api_falls_back_to_status_for_an_unknown_error_body() {
        let error = rejection(
            "/actions",
            StatusCode::BAD_REQUEST,
            b"unstructured response",
        );

        assert_eq!(
            error,
            RuntimeError::backend(Some(400), "Firecracker /actions: HTTP 400 Bad Request")
        );
    }
}
