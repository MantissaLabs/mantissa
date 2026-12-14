use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use uuid::Uuid;

use super::error::{ApiError, ApiResult};
use super::uploads::{FinishQuery, StartQuery};
use super::{Access, Registry, Route, query, router};
use crate::{Action, ContentStore, Digest, Error, ManifestReference, validate_repository};

/// Handles an authenticated repository request while preserving its streaming body.
pub type ClusterHandler =
    Arc<dyn Fn(String, Operation, Uuid, Request) -> BoxFuture<'static, Response> + Send + Sync>;

/// Carries validated OCI identifiers between the public listener and the holder routing code.
#[derive(Clone, Debug)]
pub enum Operation {
    Blob(Digest),
    Manifest(String),
    DeleteTag(String),
    RetireManifest(Digest),
    Start {
        digest: Option<Digest>,
        mount: Option<(String, Digest)>,
    },
    Upload {
        id: String,
        digest: Option<Digest>,
    },
    Tags,
    Referrers(Digest),
}

impl Operation {
    /// Parses the same OCI path at a holder before checking its peer's request.
    pub fn parse(request: &Request) -> crate::Result<(String, Self)> {
        let path = request
            .uri()
            .path()
            .strip_prefix("/v2/")
            .ok_or(Error::State("invalid peer OCI path"))?;
        let (repository, route) =
            Route::parse(path).map_err(|_| Error::State("invalid peer OCI route"))?;
        validate_repository(repository)?;
        let operation = Self::from_route(route, request)
            .map_err(|_| Error::State("invalid peer OCI request"))?;

        Ok((repository.to_owned(), operation))
    }

    /// Resolves the identifiers needed for routing before the request body is consumed.
    pub(super) fn from_route(route: Route<'_>, request: &Request) -> ApiResult<Self> {
        let operation = match route {
            Route::Blob(digest) if matches!(*request.method(), Method::GET | Method::HEAD) => {
                Self::Blob(digest.parse()?)
            }
            Route::Manifest(reference) if request.method() == Method::DELETE => {
                if reference.starts_with("sha256:") {
                    Self::RetireManifest(reference.parse()?)
                } else {
                    ManifestReference::Tag(reference).validate()?;
                    Self::DeleteTag(reference.to_owned())
                }
            }
            Route::Manifest(reference)
                if matches!(*request.method(), Method::GET | Method::HEAD | Method::PUT) =>
            {
                match reference.strip_prefix("sha256:") {
                    Some(_) => {
                        reference.parse::<Digest>()?;
                    }
                    None => ManifestReference::Tag(reference).validate()?,
                }
                Self::Manifest(reference.to_owned())
            }
            Route::StartUpload if request.method() == Method::POST => {
                let params: StartQuery = query(request)?;
                let digest = params.digest.map(|digest| digest.parse()).transpose()?;
                let mount = params
                    .mount
                    .map(|digest| digest.parse::<Digest>())
                    .transpose()?;
                let mount = params.from.zip(mount);
                if let Some((source, _)) = &mount {
                    validate_repository(source)?;
                }
                Self::Start { digest, mount }
            }
            Route::Upload(id)
                if matches!(
                    *request.method(),
                    Method::GET | Method::PUT | Method::PATCH | Method::DELETE
                ) =>
            {
                let digest = if request.method() == Method::PUT {
                    Some(query::<FinishQuery>(request)?.digest.parse()?)
                } else {
                    None
                };
                Self::Upload {
                    id: id.to_owned(),
                    digest,
                }
            }
            Route::Tags if matches!(*request.method(), Method::GET | Method::HEAD) => Self::Tags,
            Route::Referrers(digest) if matches!(*request.method(), Method::GET | Method::HEAD) => {
                Self::Referrers(digest.parse()?)
            }
            Route::Blob(_) | Route::Tags | Route::Referrers(_) => {
                return Err(ApiError::method("GET, HEAD"));
            }
            Route::Manifest(_) => return Err(ApiError::method("GET, HEAD, PUT, DELETE")),
            Route::StartUpload => return Err(ApiError::method("POST")),
            Route::Upload(_) => return Err(ApiError::method("GET, PATCH, PUT, DELETE")),
        };

        Ok(operation)
    }

    /// Requires source pull as well as destination push when mounting a shared blob.
    pub fn permissions<'a>(
        &'a self,
        repository: &'a str,
        method: &Method,
    ) -> Vec<(&'a str, Action)> {
        match self {
            Self::Start {
                mount: Some((source, _)),
                ..
            } => {
                vec![(repository, Action::Push), (source, Action::Pull)]
            }
            Self::Start { .. } | Self::Upload { .. } => vec![(repository, Action::Push)],
            Self::Manifest(_) if method == Method::PUT => vec![(repository, Action::Push)],
            Self::DeleteTag(_) | Self::RetireManifest(_) => vec![(repository, Action::Delete)],
            _ => vec![(repository, Action::Pull)],
        }
    }
}

/// Provides local OCI storage operations for callers that already authenticated and scoped a peer.
pub fn local_router(store: ContentStore) -> Router {
    router().with_state(Registry {
        store,
        access: Access::Loopback(Arc::new(|_, _, _| true)),
        cluster: None,
        advertised_origin: None,
    })
}

/// Renders a storage or routing failure in the OCI error envelope.
pub fn registry_error(error: Error) -> Response {
    ApiError::from(error).into_response()
}
