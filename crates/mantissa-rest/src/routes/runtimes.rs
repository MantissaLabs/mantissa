use axum::{Json, extract::State};
use mantissa_client::registry::{GuestRelease, GuestSelection};
use serde::{Deserialize, Serialize};

use crate::{
    auth::RestAuth, error::RestError, extract::RestJson, routes::worker_error_to_rest,
    state::AppState,
};

/// Selects a guest from a version or digest reference without allowing server-side file paths.
#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GuestInstallRequest {
    pub source: String,
    pub verification_key: Option<String>,
    #[serde(default)]
    pub if_unset: bool,
}

/// Get Firecracker guest
///
/// Shows the guest selected for new microVM workloads or reports a conflict.
#[utoipa::path(
    get,
    path = "/v1/runtimes/firecracker/boot",
    tag = "runtimes",
    responses((status = 200, description = "Firecracker guest selection", body = GuestSelection))
)]
pub async fn guest_status(
    State(state): State<AppState>,
    _auth: RestAuth,
) -> Result<Json<GuestSelection>, RestError> {
    state
        .client()
        .guest_status()
        .await
        .map(Json)
        .map_err(worker_error_to_rest)
}

/// Install Firecracker guest
///
/// Selects the guest for new workloads after the image holders save its signed release and approval.
#[utoipa::path(
    put,
    path = "/v1/runtimes/firecracker/boot",
    tag = "runtimes",
    request_body = GuestInstallRequest,
    responses((status = 200, description = "Verified guest release", body = GuestRelease))
)]
pub async fn install_guest(
    State(state): State<AppState>,
    _auth: RestAuth,
    RestJson(request): RestJson<GuestInstallRequest>,
) -> Result<Json<GuestRelease>, RestError> {
    state
        .client()
        .install_guest(request)
        .await
        .map(Json)
        .map_err(worker_error_to_rest)
}
