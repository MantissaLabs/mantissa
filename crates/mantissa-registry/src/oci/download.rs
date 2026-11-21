use std::io::SeekFrom;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::io::ReaderStream;

use super::error::{ApiError, ApiResult};
use super::{Action, CONTENT_DIGEST, OCI_SUBJECT, OCTET_STREAM, Registry, created, set_header};
use crate::{CachedLayer, Digest, Error, MAX_MANIFEST_BYTES, ManifestMetadata, ManifestReference};

type ManifestCheck = dyn Fn(Digest, &ManifestMetadata) -> crate::Result<()> + Send + Sync;

/// Lets a cluster image holder check a manifest and its descriptors before indexing them.
pub fn check_manifest_write(
    request: &mut Request,
    check: impl Fn(Digest, &ManifestMetadata) -> crate::Result<()> + Send + Sync + 'static,
) {
    let check: Arc<ManifestCheck> = Arc::new(check);
    request.extensions_mut().insert(check);
}

impl Registry {
    /// Serves digest-addressed blobs, including resumable reads, within one repository.
    pub(super) async fn blob(
        &self,
        repository: &str,
        digest: &str,
        request: Request,
    ) -> ApiResult<Response> {
        let action = match *request.method() {
            Method::HEAD | Method::GET => Action::Pull,
            Method::DELETE => Action::Delete,
            _ => return Err(ApiError::method("GET, HEAD, DELETE")),
        };
        self.require(request.headers(), &[(repository, action)])
            .await?;
        let digest: Digest = digest.parse()?;
        let repository = repository.to_owned();

        if action == Action::Delete {
            let deleted = self
                .storage(move |store| store.delete_digest(&repository, digest, false))
                .await?;

            return deleted_response(deleted, "BLOB_UNKNOWN", "unknown blob");
        }

        if request.method() == Method::HEAD {
            let size = self
                .storage(move |store| store.blob_size(&repository, digest))
                .await?
                .ok_or_else(|| ApiError::missing("BLOB_UNKNOWN", "unknown blob"))?;

            return content(
                StatusCode::OK,
                digest,
                OCTET_STREAM,
                size,
                Body::empty(),
                true,
            );
        }

        let blob = self
            .storage(move |store| store.open_blob(&repository, digest))
            .await?
            .ok_or_else(|| ApiError::missing("BLOB_UNKNOWN", "unknown blob"))?;

        let size = blob.size;
        read_blob(blob, size, digest, request.headers()).await
    }

    /// Dispatches a manifest name to the original-byte read, publication, or unlink operation.
    pub(super) async fn manifest(
        &self,
        repository: &str,
        reference: &str,
        request: Request,
    ) -> ApiResult<Response> {
        let action = match *request.method() {
            Method::HEAD | Method::GET => Action::Pull,
            Method::PUT => Action::Push,
            Method::DELETE => Action::Delete,
            _ => return Err(ApiError::method("GET, HEAD, PUT, DELETE")),
        };
        self.require(request.headers(), &[(repository, action)])
            .await?;

        if action == Action::Push {
            return self.write_manifest(repository, reference, request).await;
        }

        // An invalid tag cannot name a manifest. Lookups report it as absent.
        if action == Action::Pull && matches!(parse_reference(reference), Err(Error::Tag)) {
            return Err(ApiError::missing("MANIFEST_UNKNOWN", "unknown manifest"));
        }

        let repository = repository.to_owned();
        let reference = reference.to_owned();
        if action == Action::Delete {
            let deleted = self
                .storage(move |store| match parse_reference(&reference)? {
                    ManifestReference::Tag(tag) => store.delete_tag(&repository, tag),
                    ManifestReference::Digest(digest) => {
                        store.delete_digest(&repository, digest, true)
                    }
                })
                .await?;

            return deleted_response(deleted, "MANIFEST_UNKNOWN", "unknown manifest");
        }

        if request.method() == Method::HEAD {
            let metadata = self
                .storage(move |store| {
                    store.manifest_info(&repository, parse_reference(&reference)?)
                })
                .await?;
            let (digest, metadata, size) = metadata
                .ok_or_else(|| ApiError::missing("MANIFEST_UNKNOWN", "unknown manifest"))?;

            return content(
                StatusCode::OK,
                digest,
                &metadata.media_type,
                size,
                Body::empty(),
                false,
            );
        }

        let manifest = self
            .storage(move |store| store.open_manifest(&repository, parse_reference(&reference)?))
            .await?
            .ok_or_else(|| ApiError::missing("MANIFEST_UNKNOWN", "unknown manifest"))?;
        let size = manifest.body.size;
        let body = Body::from_stream(ReaderStream::new(manifest.body));
        content(
            StatusCode::OK,
            manifest.digest,
            &manifest.metadata.media_type,
            size,
            body,
            false,
        )
    }

    /// Bounds the manifest document and publishes it without changing the signed bytes.
    async fn write_manifest(
        &self,
        repository: &str,
        reference: &str,
        request: Request,
    ) -> ApiResult<Response> {
        parse_reference(reference)?;
        let media_type = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<mime::Mime>().ok())
            .ok_or(Error::Manifest("missing or invalid manifest content type"))?;
        let check = request.extensions().get::<Arc<ManifestCheck>>().cloned();
        let body = to_bytes(request.into_body(), MAX_MANIFEST_BYTES)
            .await
            .map_err(|_| ApiError::manifest_too_large())?;

        let name = repository.to_owned();
        let reference = reference.to_owned();
        let (digest, subject) = self
            .storage(move |store| {
                let metadata = ManifestMetadata::parse(media_type.essence_str(), &body)?;
                if let Some(check) = check {
                    check(Digest::of(&body), &metadata)?;
                }
                let subject = metadata
                    .subject
                    .as_ref()
                    .map(|descriptor| descriptor.digest.clone());
                let digest =
                    store.publish_manifest(&name, parse_reference(&reference)?, &body, metadata)?;

                Ok((digest, subject))
            })
            .await?;

        let path = format!("/v2/{repository}/manifests/{digest}");
        let mut response = created(&path, digest)?;
        if let Some(subject) = subject {
            set_header(
                &mut response,
                header::HeaderName::from_static(OCI_SUBJECT),
                &subject,
            )?;
        }

        Ok(response)
    }
}

/// Treats digest references as such even when their syntax is invalid.
fn parse_reference(reference: &str) -> crate::Result<ManifestReference<'_>> {
    if reference.contains(':') {
        return Ok(ManifestReference::Digest(reference.parse()?));
    }

    let reference = ManifestReference::Tag(reference);
    reference.validate()?;

    Ok(reference)
}

/// Maps an absent repository member to the resource-specific OCI error.
fn deleted_response(
    deleted: bool,
    code: &'static str,
    message: &'static str,
) -> ApiResult<Response> {
    if deleted {
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    Err(ApiError::missing(code, message))
}

/// Returns the exact size, content type, and canonical digest for both GET and HEAD.
fn content(
    status: StatusCode,
    digest: Digest,
    media_type: &str,
    size: u64,
    body: Body,
    accepts_ranges: bool,
) -> ApiResult<Response> {
    let mut response = (status, body).into_response();
    set_header(&mut response, header::CONTENT_TYPE, media_type)?;
    set_header(&mut response, header::CONTENT_LENGTH, &size.to_string())?;
    set_header(
        &mut response,
        header::HeaderName::from_static(CONTENT_DIGEST),
        &digest.to_string(),
    )?;
    if accepts_ranges {
        set_header(&mut response, header::ACCEPT_RANGES, "bytes")?;
    }

    Ok(response)
}

/// Serves verified cached bytes using the same ranges and headers as a holder.
pub async fn cached_layer_response(
    layer: Arc<CachedLayer>,
    digest: Digest,
    headers: &HeaderMap,
    permit: OwnedSemaphorePermit,
) -> Response {
    let file = match layer.open() {
        Ok(file) => file,
        Err(error) => return ApiError::from(Error::Io(error)).into_response(),
    };
    let response = read_blob(file, layer.size, digest, headers)
        .await
        .into_response();

    response.map(|body| {
        Body::from_stream(body.into_data_stream().map(move |frame| {
            // Keep both the file and the download slot until the response is dropped.
            let _response = (&layer, &permit);
            frame
        }))
    })
}

/// Opens only the requested slice of a blob when the client is resuming a download.
async fn read_blob(
    mut blob: impl AsyncRead + AsyncSeek + Unpin + Send + 'static,
    size: u64,
    digest: Digest,
    headers: &HeaderMap,
) -> ApiResult<Response> {
    let Some((start, end)) = byte_range(headers, size)? else {
        let body = Body::from_stream(ReaderStream::new(blob));

        return content(StatusCode::OK, digest, OCTET_STREAM, size, body, true);
    };

    blob.seek(SeekFrom::Start(start))
        .await
        .map_err(Error::from)?;
    let length = end - start + 1;
    let body = Body::from_stream(ReaderStream::new(blob.take(length)));
    let mut response = content(
        StatusCode::PARTIAL_CONTENT,
        digest,
        OCTET_STREAM,
        length,
        body,
        true,
    )?;
    let range = format!("bytes {start}-{end}/{size}");
    set_header(&mut response, header::CONTENT_RANGE, &range)?;

    Ok(response)
}

/// Resolves a single byte range. Unsupported range units and multi-range requests
/// fall back to a normal download so clients can still retrieve the blob.
fn byte_range(headers: &HeaderMap, size: u64) -> ApiResult<Option<(u64, u64)>> {
    let Some(value) = headers.get(header::RANGE) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ApiError::download_range(size))?;
    let Some(value) = value.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if value.contains(',') {
        return Ok(None);
    }

    let (start, end) = value
        .split_once('-')
        .ok_or_else(|| ApiError::download_range(size))?;
    let last = size
        .checked_sub(1)
        .ok_or_else(|| ApiError::download_range(size))?;
    if start.is_empty() {
        let suffix: u64 = end.parse().map_err(|_| ApiError::download_range(size))?;
        if suffix == 0 {
            return Err(ApiError::download_range(size));
        }

        return Ok(Some((size.saturating_sub(suffix), last)));
    }

    let start: u64 = start.parse().map_err(|_| ApiError::download_range(size))?;
    let end = if end.is_empty() {
        last
    } else {
        end.parse::<u64>()
            .map_err(|_| ApiError::download_range(size))?
            .min(last)
    };
    if start > end {
        return Err(ApiError::download_range(size));
    }

    Ok(Some((start, end)))
}
