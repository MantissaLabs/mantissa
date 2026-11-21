use std::io;

use axum::extract::Request;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use serde::Deserialize;
use tokio_util::io::StreamReader;

use super::error::{ApiError, ApiResult};
use super::{Action, Registry, created, location, query, set_header};
use crate::manifest::validate_repository;
use crate::upload::UploadPart;
use crate::{Digest, Error, UploadId};

const UPLOAD_UUID: &str = "docker-upload-uuid";

#[derive(Deserialize)]
pub(super) struct StartQuery {
    pub digest: Option<String>,
    pub mount: Option<String>,
    pub from: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct FinishQuery {
    pub digest: String,
}

impl Registry {
    /// Starts an upload, completes a single POST, or mounts authorized repository content.
    pub(super) async fn start_upload(
        &self,
        repository: &str,
        request: Request,
    ) -> ApiResult<Response> {
        if request.method() != Method::POST {
            return Err(ApiError::method("POST"));
        }
        let parameters: StartQuery = query(&request)?;
        if let (Some(mount), Some(source)) = (&parameters.mount, parameters.from) {
            validate_repository(&source)?;
            let permissions = [(repository, Action::Push), (source.as_str(), Action::Pull)];
            self.require(request.headers(), &permissions).await?;

            let digest = mount.parse::<Digest>()?;
            let target = repository.to_owned();
            let mounted = self
                .storage(move |store| store.mount_blob(&source, &target, digest))
                .await?;
            if mounted {
                return blob_created(repository, digest);
            }
        } else {
            self.require(request.headers(), &[(repository, Action::Push)])
                .await?;
            if let Some(mount) = parameters.mount {
                mount.parse::<Digest>()?;
            }
        }

        let digest = parameters
            .digest
            .map(|digest| digest.parse::<Digest>())
            .transpose()?;
        let name = repository.to_owned();
        let id = self.storage(move |store| store.begin_upload(&name)).await?;
        let Some(digest) = digest else {
            return upload_location(StatusCode::ACCEPTED, repository, id, 0);
        };

        let result = self.write_part(repository, id, Some(digest), request).await;
        if result.is_err() {
            // A single POST never exposes its session ID to the client on failure.
            let name = repository.to_owned();
            let _ = self
                .storage(move |store| store.cancel_upload(&name, id))
                .await;
        }

        result
    }

    /// Keeps upload status and mutations scoped to the repository that owns the session.
    pub(super) async fn upload(
        &self,
        repository: &str,
        id: &str,
        request: Request,
    ) -> ApiResult<Response> {
        match *request.method() {
            Method::GET | Method::PATCH | Method::PUT | Method::DELETE => {}
            _ => return Err(ApiError::method("GET, PATCH, PUT, DELETE")),
        }
        self.require(request.headers(), &[(repository, Action::Push)])
            .await?;
        let id: UploadId = id.parse().map_err(|_| Error::UploadUnknown)?;
        let name = repository.to_owned();

        match *request.method() {
            Method::GET => {
                let offset = self
                    .storage(move |store| store.upload_offset(&name, id))
                    .await?;
                upload_location(StatusCode::NO_CONTENT, repository, id, offset)
            }
            Method::PATCH => self.write_part(repository, id, None, request).await,
            Method::PUT => {
                let parameters: FinishQuery = query(&request)?;
                let digest = parameters.digest.parse::<Digest>()?;

                self.write_part(repository, id, Some(digest), request).await
            }
            Method::DELETE => {
                self.storage(move |store| store.cancel_upload(&name, id))
                    .await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            _ => Err(ApiError::method("GET, PATCH, PUT, DELETE")),
        }
    }

    /// Streams request frames directly into the upload worker and reports the durable offset.
    async fn write_part(
        &self,
        repository: &str,
        id: UploadId,
        digest: Option<Digest>,
        request: Request,
    ) -> ApiResult<Response> {
        let part = parse_part(request.headers())?;
        let body = request
            .into_body()
            .into_data_stream()
            .map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof));
        let offset = self
            .store
            .write_upload(repository, id, part, digest, StreamReader::new(body))
            .await?;

        match digest {
            Some(digest) => blob_created(repository, digest),
            None => upload_location(StatusCode::ACCEPTED, repository, id, offset),
        }
    }
}

/// Combines optional HTTP body length and OCI chunk bounds into one upload part.
fn parse_part(headers: &HeaderMap) -> ApiResult<UploadPart> {
    let length = headers
        .get(header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or(Error::SizeMismatch)
        })
        .transpose()?;

    let Some(range) = headers.get(header::CONTENT_RANGE) else {
        return Ok(UploadPart {
            offset: None,
            length,
        });
    };

    let range = range
        .to_str()
        .map_err(|_| ApiError::invalid_request("invalid upload content range"))?;
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| ApiError::invalid_request("invalid upload content range"))?;
    let start = start
        .parse::<u64>()
        .map_err(|_| ApiError::invalid_request("invalid upload start offset"))?;
    let end = end
        .parse::<u64>()
        .map_err(|_| ApiError::invalid_request("invalid upload end offset"))?;
    let range_length = end
        .checked_sub(start)
        .and_then(|difference| difference.checked_add(1))
        .ok_or_else(|| ApiError::invalid_request("invalid upload content range"))?;
    if length.is_some_and(|length| length != range_length) {
        return Err(Error::SizeMismatch.into());
    }

    Ok(UploadPart {
        offset: Some(start),
        length: Some(range_length),
    })
}

/// Publishes the digest and location only after the store accepts the blob.
fn blob_created(repository: &str, digest: Digest) -> ApiResult<Response> {
    created(&format!("/v2/{repository}/blobs/{digest}"), digest)
}

/// Returns the upload location, UUID, and inclusive end of the bytes committed so far.
fn upload_location(
    status: StatusCode,
    repository: &str,
    id: UploadId,
    offset: u64,
) -> ApiResult<Response> {
    let path = format!("/v2/{repository}/blobs/uploads/{id}");
    let mut response = location(status, &path)?;
    set_header(&mut response, header::RANGE, &saved_range(offset))?;
    set_header(
        &mut response,
        header::HeaderName::from_static(UPLOAD_UUID),
        &id.to_string(),
    )?;

    Ok(response)
}

/// Converts an exclusive saved offset to the OCI response's inclusive range.
pub(super) fn saved_range(offset: u64) -> String {
    format!("0-{}", offset.saturating_sub(1))
}
