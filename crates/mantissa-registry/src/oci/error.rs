use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::Error;

pub(super) type ApiResult<T> = Result<T, ApiError>;

/// Keeps protocol errors stable while logging storage failures on the server.
pub(super) struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    header: Option<(header::HeaderName, HeaderValue)>,
}

impl ApiError {
    /// Builds the client-visible portion of an OCI API failure.
    fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            header: None,
        }
    }

    /// Rejects a request that does not identify any supported OCI endpoint.
    pub(super) fn endpoint() -> Self {
        Self::new(StatusCode::NOT_FOUND, "UNSUPPORTED", "unknown OCI endpoint")
    }

    /// Reports an invalid repository before the authorization callback sees it.
    pub(super) fn invalid_name() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            "invalid repository name",
        )
    }

    /// Reports invalid input without echoing its raw headers or query parameters.
    pub(super) fn invalid_request(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "UNSUPPORTED", message)
    }

    /// Reports that the caller lacks the permission required for this operation.
    pub(super) fn denied() -> Self {
        Self::new(StatusCode::FORBIDDEN, "DENIED", "repository access denied")
    }

    /// Requests a new scoped Bearer token for an absent or insufficient access token.
    pub(super) fn unauthorized(challenge: &str) -> Self {
        let mut error = Self::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "registry access token required",
        );
        if let Ok(value) = challenge.parse() {
            error.header = Some((header::WWW_AUTHENTICATE, value));
        }

        error
    }

    /// Challenges for the registry login password at the TLS token endpoint.
    pub(super) fn login_required() -> Self {
        let mut error = Self::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "invalid or expired registry login credential",
        );
        error.header = Some((
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"Mantissa registry\""),
        ));

        error
    }

    /// Reports an unknown repository, blob, manifest, or upload in its own OCI terms.
    pub(super) fn missing(code: &'static str, message: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    /// Reports a supported endpoint that does not accept the request's HTTP method.
    pub(super) fn method(allowed: &'static str) -> Self {
        let mut error = Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "method not allowed",
        );
        error.header = Some((header::ALLOW, HeaderValue::from_static(allowed)));

        error
    }

    /// Reports a manifest body that exceeds the bounded parser's input size.
    pub(super) fn manifest_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "MANIFEST_INVALID",
            "manifest exceeds its byte limit",
        )
    }

    /// Reports an unavailable download range with the complete blob size.
    pub(super) fn download_range(size: u64) -> Self {
        let mut error = Self::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "SIZE_INVALID",
            "requested range is outside the blob",
        );
        if let Ok(value) = format!("bytes */{size}").parse() {
            error.header = Some((header::CONTENT_RANGE, value));
        }

        error
    }

    /// Reports a rejected upload offset with the byte range already saved for that upload.
    pub(super) fn upload_range(offset: u64) -> Self {
        let mut error = Self::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "BLOB_UPLOAD_INVALID",
            "upload part is out of order",
        );
        if let Ok(value) = super::uploads::saved_range(offset).parse() {
            error.header = Some((header::RANGE, value));
        }

        error
    }

    /// Records internal details in daemon logs and returns a stable, sanitized error.
    pub(super) fn worker(error: impl std::fmt::Display) -> Self {
        tracing::warn!(%error, "OCI registry operation failed");

        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UNSUPPORTED",
            "registry operation failed",
        )
    }
}

impl From<Error> for ApiError {
    /// Maps failures at the storage boundary to the corresponding OCI status and code.
    fn from(error: Error) -> Self {
        match error {
            Error::Repository => Self::invalid_name(),
            Error::RepositoryUnknown => Self::missing("NAME_UNKNOWN", "unknown repository"),
            Error::Denied => Self::denied(),
            Error::ManifestUnknown => Self::missing("MANIFEST_UNKNOWN", "unknown manifest"),
            Error::BlobUnknown => Self::missing("BLOB_UNKNOWN", "unknown blob"),
            Error::ManifestReferenced => Self::new(
                StatusCode::CONFLICT,
                "DENIED",
                "another manifest still refers to this digest",
            ),
            Error::SignatureSubjectRequired => Self::new(
                StatusCode::PRECONDITION_FAILED,
                "DENIED",
                "include the signature's retiring subject in the same deletion batch",
            ),
            Error::Retiring => {
                let mut error = Self::new(
                    StatusCode::CONFLICT,
                    "DENIED",
                    "image digest is being retired",
                );
                error.header = Some((
                    header::HeaderName::from_static(crate::IMAGE_RETIRING_HEADER),
                    HeaderValue::from_static("1"),
                ));
                error
            }
            Error::Tag | Error::Manifest(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                "invalid manifest or tag",
            ),
            Error::ImmutableTag => Self::new(
                StatusCode::CONFLICT,
                "DENIED",
                "registry tag is already bound to a different manifest",
            ),
            Error::Unavailable => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "UNAVAILABLE",
                "registry holders are unavailable, retry the request",
            ),
            Error::MemberSyncing(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "UNAVAILABLE",
                "an image holder is still syncing with the cluster",
            ),
            Error::ManifestBlobUnknown => Self::new(
                StatusCode::BAD_REQUEST,
                "MANIFEST_BLOB_UNKNOWN",
                "manifest references missing content",
            ),
            Error::Digest | Error::DigestMismatch => Self::new(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "invalid or mismatched digest",
            ),
            Error::SizeMismatch => Self::new(
                StatusCode::BAD_REQUEST,
                "SIZE_INVALID",
                "uploaded length does not match",
            ),
            Error::Offset { expected } => Self::upload_range(expected),
            Error::UploadUnknown => Self::missing("BLOB_UPLOAD_UNKNOWN", "unknown blob upload"),
            Error::Finalizing | Error::UploadBusy => Self::new(
                StatusCode::CONFLICT,
                "BLOB_UPLOAD_INVALID",
                "upload is in use",
            ),
            Error::TransferLimit => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "TOOMANYREQUESTS",
                "registry transfer limit reached",
            ),
            Error::DiskHeadroom | Error::RepositoryQuota => Self::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "UNSUPPORTED",
                "registry storage limit reached",
            ),
            Error::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Self::new(
                StatusCode::BAD_REQUEST,
                "SIZE_INVALID",
                "upload body ended unexpectedly",
            ),
            Error::Io(error) if error.kind() == std::io::ErrorKind::StorageFull => Self::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "UNSUPPORTED",
                "registry storage is full",
            ),
            error => Self::worker(error),
        }
    }
}

impl IntoResponse for ApiError {
    /// Uses the OCI JSON error envelope and preserves any recovery headers.
    fn into_response(self) -> Response {
        let body = Json(json!({ "errors": [{ "code": self.code, "message": self.message }] }));
        let mut response = (self.status, body).into_response();
        if let Some((name, value)) = self.header {
            response.headers_mut().insert(name, value);
        }

        response
    }
}
