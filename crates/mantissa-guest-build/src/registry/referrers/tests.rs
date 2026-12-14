use std::sync::Arc;

use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use oci_client::Client;
use oci_client::secrets::RegistryAuth;
use oci_client::transport::{Body, Request};
use parking_lot::Mutex;
use tower::service_fn;

use super::*;
use crate::registry::digest;

/// Models the registry errors that distinguish a new tag from one the publisher cannot read.
fn tag_error(status: StatusCode, code: &str) -> Response<Vec<u8>> {
    let error = serde_json::json!({
        "errors": [
            { "code": code }
        ]
    });

    Response::builder()
        .status(status)
        .body(error.to_string().into_bytes())
        .expect("valid registry response")
}

/// Serves the digest tag through the real OCI client while the referrers
/// endpoint returns 404, as it does on GHCR.
fn registry(tag: Response<Vec<u8>>) -> BootRegistry {
    let subject = digest(b"guest index");
    let reference = Reference::with_digest("registry.test".into(), "guest".into(), subject.clone());
    let path = format!("/v2/guest/manifests/{}", subject.replace(':', "-"));

    let storage = Arc::new(Mutex::new(tag));
    let transport = service_fn(move |request| serve_tag(request, path.clone(), storage.clone()));

    BootRegistry {
        client: Client::new_with_transport(Default::default(), transport),
        reference,
        auth: RegistryAuth::Anonymous,
    }
}

/// Handles only the requests needed for OCI signature discovery. Verifying the
/// request path catches tags derived from the signature instead of the guest.
async fn serve_tag(
    request: Request,
    path: String,
    storage: Arc<Mutex<Response<Vec<u8>>>>,
) -> Result<Response<Body>, oci_client::transport::BoxError> {
    let url = request.uri().path();
    if url == "/v2/" {
        return Ok(Response::new(Body::empty()));
    }

    if url.starts_with("/v2/guest/referrers/") {
        return Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())?);
    }

    assert_eq!(url, path, "the referrers tag must use the guest digest");
    match *request.method() {
        Method::GET => {
            let tag = storage.lock();
            Ok(Response::builder()
                .status(tag.status())
                .body(Body::from_bytes(tag.body().clone()))?)
        }
        Method::PUT => {
            let bytes = request.into_body().collect().await?.to_bytes();
            *storage.lock() = Response::new(bytes.to_vec());

            Ok(Response::builder()
                .status(StatusCode::CREATED)
                .header("Location", path)
                .body(Body::empty())?)
        }
        _ => panic!("unexpected registry request"),
    }
}

/// Publishing another signature must keep the original one discoverable.
/// Retrying the same upload must leave the list unchanged.
#[tokio::test]
async fn fallback_tag_lists_each_signature_once() -> Result<()> {
    let registry = registry(tag_error(StatusCode::NOT_FOUND, "MANIFEST_UNKNOWN"));
    let first = b"first signature manifest";
    let second = b"second signature manifest";

    registry.ensure_signature_listed(first).await?;
    registry.ensure_signature_listed(second).await?;
    registry.ensure_signature_listed(first).await?;

    let index = registry
        .client
        .pull_referrers(&registry.reference, Some(SIGNATURE_MEDIA_TYPE))
        .await?;
    let digests: Vec<_> = index
        .manifests
        .into_iter()
        .map(|entry| entry.digest)
        .collect();
    assert_eq!(digests, [digest(first), digest(second)]);

    Ok(())
}

/// Signature discovery filters out other artifact types. The publisher must
/// still keep them when it updates the shared OCI tag.
#[tokio::test]
async fn fallback_keeps_other_attachments() -> Result<()> {
    let report = index_entry(
        b"report",
        MANIFEST_MEDIA_TYPE,
        "application/vnd.example.report",
    )?;
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX_MEDIA_TYPE,
        "manifests": [report]
    });
    let registry = registry(Response::new(serde_json::to_vec(&index)?));

    registry.ensure_signature_listed(b"guest signature").await?;

    let updated = registry
        .client
        .pull_referrers(&registry.reference, None)
        .await?;
    let [original, signature] = updated.manifests.as_slice() else {
        panic!("expected the original report and the added signature");
    };

    assert_eq!(original.digest, report.digest);
    assert_eq!(signature.digest, digest(b"guest signature"));

    Ok(())
}

/// A failed read must never authorize replacing an existing attachment list.
#[tokio::test]
async fn denied_tag_read_aborts_publication() {
    let registry = registry(tag_error(StatusCode::FORBIDDEN, "DENIED"));

    let error = registry
        .ensure_signature_listed(b"new signature")
        .await
        .expect_err("the publisher cannot read the existing tag");
    let Some(OciDistributionError::RegistryError { envelope, .. }) = error.downcast_ref() else {
        panic!("expected an OCI permission error, got {error}");
    };
    assert_eq!(envelope.errors[0].code, OciErrorCode::Denied);
}
