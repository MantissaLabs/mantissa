use std::path::Path;
use std::time::Duration;

use futures::TryStreamExt;
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;

use crate::runtime::types::{RuntimeError, RuntimeResult};

const MAX_RESPONSE_BYTES: usize = 4096;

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
            return Err(RuntimeError::backend(
                Some(status.as_u16()),
                format!("Firecracker {path}: {}", String::from_utf8_lossy(&bytes)),
            ));
        }

        Ok(bytes)
    }
}

/// Keeps transport failures associated with their VMM operation.
fn failure(operation: &str, error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::OperationFailed(format!("Firecracker {operation}: {error}"))
}
