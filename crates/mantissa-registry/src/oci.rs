use std::future::Future;
use std::io;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use tokio::net::TcpListener;

use crate::ContentStore;
use crate::manifest::validate_repository;

mod discovery;
mod download;
mod error;
mod uploads;

use error::{ApiError, ApiResult};

const API_VERSION: &str = "docker-distribution-api-version";
const CONTENT_DIGEST: &str = "docker-content-digest";
const OCI_SUBJECT: &str = "oci-subject";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCTET_STREAM: &str = "application/octet-stream";

/// The permission checked before an OCI operation looks up repository data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Pull,
    Push,
    Delete,
}

type Authorizer = dyn Fn(&HeaderMap, Action, &str) -> bool + Send + Sync;

#[derive(Clone)]
struct Registry {
    store: ContentStore,
    authorize: Arc<Authorizer>,
}

enum Route<'a> {
    Blob(&'a str),
    Manifest(&'a str),
    StartUpload,
    Upload(&'a str),
    Tags,
    Referrers(&'a str),
}

/// Serves the local OCI API on loopback using the caller's repository permissions.
/// The caller also owns listener shutdown, so tests can release the store and reopen it.
pub async fn serve_loopback(
    listener: TcpListener,
    store: ContentStore,
    authorize: impl Fn(&HeaderMap, Action, &str) -> bool + Send + Sync + 'static,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the local OCI listener needs a loopback address",
        ));
    }

    let registry = Registry {
        store,
        authorize: Arc::new(authorize),
    };
    let router = Router::new()
        .route("/v2", get(version))
        .route("/v2/", get(version))
        .route("/v2/{*path}", any(oci_request))
        .with_state(registry);

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
}

/// Identifies the listener as an OCI registry before a client chooses a repository.
async fn version() -> Response {
    let mut response = StatusCode::OK.into_response();
    response.headers_mut().insert(
        API_VERSION,
        axum::http::HeaderValue::from_static("registry/2.0"),
    );

    response
}

/// Runs a repository request and keeps OCI headers and HEAD handling uniform across routes.
async fn oci_request(
    State(registry): State<Registry>,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Response {
    let head = request.method() == Method::HEAD;
    let mut response = match path {
        Ok(Path(path)) => registry.dispatch(&path, request).await.into_response(),
        Err(_) => ApiError::invalid_name().into_response(),
    };
    response.headers_mut().insert(
        API_VERSION,
        axum::http::HeaderValue::from_static("registry/2.0"),
    );
    if head {
        *response.body_mut() = axum::body::Body::empty();
    }

    response
}

impl Registry {
    /// Resolves the endpoint suffix so repositories may contain multiple path segments.
    async fn dispatch(&self, path: &str, request: Request) -> ApiResult<Response> {
        let (repository, route) = Route::parse(path)?;
        validate_repository(repository)?;

        match route {
            Route::Blob(digest) => self.blob(repository, digest, request).await,
            Route::Manifest(reference) => self.manifest(repository, reference, request).await,
            Route::StartUpload => self.start_upload(repository, request).await,
            Route::Upload(id) => self.upload(repository, id, request).await,
            Route::Tags => self.tags(repository, request).await,
            Route::Referrers(digest) => self.referrers(repository, digest, request).await,
        }
    }

    /// Rejects a request before its repository metadata or content can be read or changed.
    fn require(&self, headers: &HeaderMap, action: Action, repository: &str) -> ApiResult<()> {
        if !(self.authorize)(headers, action, repository) {
            return Err(ApiError::denied());
        }

        Ok(())
    }

    /// Runs synchronous Redb and disk operations away from the HTTP executor.
    async fn storage<T: Send + 'static>(
        &self,
        operation: impl FnOnce(ContentStore) -> crate::Result<T> + Send + 'static,
    ) -> ApiResult<T> {
        let store = self.store.clone();
        let result = tokio::task::spawn_blocking(move || operation(store))
            .await
            .map_err(ApiError::worker)?;

        Ok(result?)
    }
}

impl<'a> Route<'a> {
    /// Reads the method-independent part of an OCI path without reserving repository prefixes.
    fn parse(path: &'a str) -> ApiResult<(&'a str, Self)> {
        let (parent, value) = path.rsplit_once('/').ok_or_else(ApiError::endpoint)?;
        let (repository, collection) = parent.rsplit_once('/').ok_or_else(ApiError::endpoint)?;

        let route = match collection {
            "blobs" if value == "uploads" => Self::StartUpload,
            "blobs" => Self::Blob(value),
            "manifests" => Self::Manifest(value),
            "tags" if value == "list" => Self::Tags,
            "referrers" => Self::Referrers(value),
            "uploads" => {
                let repository = repository
                    .strip_suffix("/blobs")
                    .ok_or_else(ApiError::endpoint)?;
                let upload = if value.is_empty() {
                    Self::StartUpload
                } else {
                    Self::Upload(value)
                };

                return Ok((repository, upload));
            }
            _ => return Err(ApiError::endpoint()),
        };

        Ok((repository, route))
    }
}

/// Decodes OCI query parameters without returning the raw query in an error.
fn query<T: serde::de::DeserializeOwned>(request: &Request) -> ApiResult<T> {
    serde_urlencoded::from_str(request.uri().query().unwrap_or_default())
        .map_err(|_| ApiError::invalid_request("invalid query parameters"))
}

/// Adds a header built from validated repository names, digests, or response sizes.
fn set_header(response: &mut Response, key: header::HeaderName, value: &str) -> ApiResult<()> {
    let value = axum::http::HeaderValue::from_str(value).map_err(ApiError::worker)?;
    response.headers_mut().insert(key, value);

    Ok(())
}

/// Returns an empty response with a relative location owned by this registry.
fn location(status: StatusCode, path: &str) -> ApiResult<Response> {
    let mut response = status.into_response();
    set_header(&mut response, header::LOCATION, path)?;

    Ok(response)
}

/// Adds the canonical digest to the response for a successful publication.
fn created(path: &str, digest: crate::Digest) -> ApiResult<Response> {
    let mut response = location(StatusCode::CREATED, path)?;
    set_header(
        &mut response,
        header::HeaderName::from_static(CONTENT_DIGEST),
        &digest.to_string(),
    )?;

    Ok(response)
}
