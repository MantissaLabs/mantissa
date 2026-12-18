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

    /// Attach the reserved PCI functions before boot. Firecracker requires
    /// the same per-VM device ID in the request path and body.
    pub(super) async fn attach_gpus(&self, devices: &[String]) -> RuntimeResult<()> {
        for (index, device) in devices.iter().enumerate() {
            let id = format!("gpu{index}");
            let address = super::vfio::pci_address(device).map_err(super::failure)?;
            let settings = serde_json::json!({
                "id": id,
                "sbdf": address,
            });

            self.put(&format!("/device-passthrough/{id}"), &settings)
                .await?;
        }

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

    /// The VMM must receive one request per GPU with the raw host PCI
    /// address. A rejection stops the boot before any later devices are sent.
    #[tokio::test]
    async fn firecracker_api_attaches_reserved_gpus_in_order() -> anyhow::Result<()> {
        use axum::{Json, Router, extract::Path, routing::put};
        use tokio::net::UnixListener;

        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("api.sock");
        let listener = UnixListener::bind(&socket)?;
        let api = Api::new(&socket)?;

        let (sender, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let handler = move |Path(id): Path<String>, Json(body): Json<serde_json::Value>| async move {
            let status = if id == "gpu1" {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::NO_CONTENT
            };

            sender.send((id, body)).expect("record GPU request");
            status
        };
        let router = Router::new().route("/device-passthrough/{id}", put(handler));
        let devices = [
            "vfio:0000:01:00.0",
            "vfio:0000:02:00.0",
            "vfio:0000:03:00.0",
        ]
        .map(String::from);

        let result = tokio::select! {
            result = api.attach_gpus(&devices) => result,
            result = axum::serve(listener, router) => anyhow::bail!("VMM socket closed: {result:?}"),
        };

        let error = result.expect_err("continued after the VMM rejected the second GPU");
        assert!(
            error.to_string().contains("/device-passthrough/gpu1"),
            "{error}"
        );

        for (expected, address) in [("gpu0", "0000:01:00.0"), ("gpu1", "0000:02:00.0")] {
            let (id, body) = requests.try_recv()?;
            assert_eq!(id, expected);
            assert_eq!(
                body,
                serde_json::json!({
                    "id": expected,
                    "sbdf": address,
                })
            );
        }

        assert!(
            requests.try_recv().is_err(),
            "sent a third GPU after rejection"
        );

        Ok(())
    }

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
