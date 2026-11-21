use std::io;
use std::net::Ipv4Addr;

use axum::http::{Method, StatusCode, header};
use mantissa_registry::{Action, ContentStore, Digest, Limits, serve_loopback};
use reqwest::{Client, RequestBuilder, Response};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const REPOSITORY: &str = "examples/guests/boot";
const OTHER: &str = "examples/guests/mirror";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_CONFIG: &str = "application/vnd.oci.empty.v1+json";
const SIGNATURE: &str = "application/vnd.example.signature";
const CONTENT_DIGEST: &str = "docker-content-digest";

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Registry {
    client: Client,
    base: String,
    _directory: tempfile::TempDir,
    _shutdown: oneshot::Sender<()>,
}

impl Registry {
    /// Starts a fresh listener whose requests must pass the test's repository permission policy.
    async fn start(
        authorize: impl Fn(&header::HeaderMap, Action, &str) -> bool + Send + Sync + 'static,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let store = ContentStore::open(directory.path().join("registry"), Limits::default())?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let base = format!("http://{}", listener.local_addr()?);
        let (shutdown, signal) = oneshot::channel();

        tokio::spawn(serve_loopback(listener, store, authorize, async {
            let _ = signal.await;
        }));

        Ok(Self {
            client: Client::new(),
            base,
            _directory: directory,
            _shutdown: shutdown,
        })
    }

    /// Sends an OCI request using the same URL form returned in upload locations.
    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client.request(method, format!("{}{path}", self.base))
    }

    /// Publishes a test blob through the single-request OCI upload path.
    async fn put_blob(
        &self,
        repository: &str,
        bytes: &'static [u8],
    ) -> Result<Digest, reqwest::Error> {
        let digest = Digest::of(bytes);
        let path = format!("/v2/{repository}/blobs/uploads/?digest={digest}");
        let response = self
            .request(Method::POST, &path)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "publish blob {digest}"
        );

        Ok(digest)
    }

    /// Uploads exact manifest bytes so tests can compare digests and response bodies.
    async fn put_manifest(
        &self,
        reference: &str,
        media_type: &str,
        body: &[u8],
    ) -> Result<Response, reqwest::Error> {
        let path = format!("/v2/{REPOSITORY}/manifests/{reference}");
        self.request(Method::PUT, &path)
            .header(header::CONTENT_TYPE, media_type)
            .body(body.to_owned())
            .send()
            .await
    }
}

/// Builds a descriptor from readable fixture bytes instead of hardcoded hashes and lengths.
fn descriptor(media_type: &str, bytes: &[u8]) -> Value {
    json!({
        "mediaType": media_type,
        "digest": Digest::of(bytes).to_string(),
        "size": bytes.len(),
    })
}

/// Checks that final upload failures preserve the accepted offset and clients can resume reads.
#[tokio::test]
async fn oci_resumes_chunked_uploads_and_blob_downloads() -> TestResult {
    let registry = Registry::start(|_, _, _| true).await?;
    let check = registry.request(Method::GET, "/v2/").send().await?;
    assert_eq!(check.status(), StatusCode::OK, "advertise OCI API support");
    let start = registry
        .request(Method::POST, &format!("/v2/{REPOSITORY}/blobs/uploads/"))
        .send()
        .await?;
    assert_eq!(start.status(), StatusCode::ACCEPTED, "open upload");
    let location = start.headers()[header::LOCATION].to_str()?.to_owned();

    let first = registry
        .request(Method::PATCH, &location)
        .header(header::CONTENT_RANGE, "0-4")
        .body("hello")
        .send()
        .await?;
    assert_eq!(
        first.status(),
        StatusCode::ACCEPTED,
        "accept the first part"
    );
    assert_eq!(
        first.headers()[header::RANGE],
        "0-4",
        "acknowledge committed offsets"
    );

    let out_of_order = registry
        .request(Method::PATCH, &location)
        .header(header::CONTENT_RANGE, "6-6")
        .body("!")
        .send()
        .await?;
    assert_eq!(
        out_of_order.status(),
        StatusCode::RANGE_NOT_SATISFIABLE,
        "reject skipped bytes"
    );

    let wrong = Digest::of(b"wrong digest");
    let rejected = registry
        .request(Method::PUT, &format!("{location}?digest={wrong}"))
        .body(" world")
        .send()
        .await?;
    assert_eq!(
        rejected.status(),
        StatusCode::BAD_REQUEST,
        "reject wrong digest"
    );
    assert_eq!(
        rejected.json::<Value>().await?["errors"][0]["code"],
        "DIGEST_INVALID"
    );

    let status = registry.request(Method::GET, &location).send().await?;
    assert_eq!(
        status.status(),
        StatusCode::NO_CONTENT,
        "read current upload offset"
    );
    assert_eq!(
        status.headers()[header::RANGE],
        "0-4",
        "failed close must preserve the offset"
    );

    let digest = Digest::of(b"hello world");
    let final_chunk = futures_util::stream::iter([Ok::<_, io::Error>(b" world".to_vec())]);
    let finished = registry
        .request(Method::PUT, &format!("{location}?digest={digest}"))
        .body(reqwest::Body::wrap_stream(final_chunk))
        .send()
        .await?;
    assert_eq!(
        finished.status(),
        StatusCode::CREATED,
        "accept a chunked closing body"
    );
    assert_eq!(finished.headers()[CONTENT_DIGEST], digest.to_string());

    let blob = finished.headers()[header::LOCATION].to_str()?;
    let head = registry.request(Method::HEAD, blob).send().await?;
    assert_eq!(head.status(), StatusCode::OK, "find published blob");
    assert_eq!(head.headers()[header::CONTENT_LENGTH], "11");
    assert!(head.bytes().await?.is_empty(), "HEAD must omit content");

    let range = registry
        .request(Method::GET, blob)
        .header(header::RANGE, "bytes=-5")
        .send()
        .await?;
    assert_eq!(
        range.status(),
        StatusCode::PARTIAL_CONTENT,
        "serve a suffix range"
    );
    assert_eq!(range.headers()[header::CONTENT_RANGE], "bytes 6-10/11");
    assert_eq!(range.bytes().await?.as_ref(), b"world");

    let unsatisfied = registry
        .request(Method::GET, blob)
        .header(header::RANGE, "bytes=12-13")
        .send()
        .await?;
    assert_eq!(
        unsatisfied.status(),
        StatusCode::RANGE_NOT_SATISFIABLE,
        "reject an invalid range"
    );
    assert_eq!(unsatisfied.headers()[header::CONTENT_RANGE], "bytes */11");

    Ok(())
}

/// Mounting and deletion must enforce independent permissions and repository membership.
#[tokio::test]
async fn oci_mounts_and_deletes_repository_membership_only_with_permission() -> TestResult {
    let registry = Registry::start(|headers, action, repository| match action {
        Action::Pull if repository == REPOSITORY => headers.contains_key("x-source-pull"),
        Action::Push if repository == OTHER => headers.contains_key("x-target-push"),
        Action::Delete => headers.contains_key("x-delete"),
        _ => true,
    })
    .await?;
    let digest = registry.put_blob(REPOSITORY, b"shared layer").await?;
    let source = format!("/v2/{REPOSITORY}/blobs/{digest}");
    let target = format!("/v2/{OTHER}/blobs/{digest}");
    let mount = format!("/v2/{OTHER}/blobs/uploads/?mount={digest}&from={REPOSITORY}");

    let before = registry.request(Method::HEAD, &target).send().await?;
    assert_eq!(
        before.status(),
        StatusCode::NOT_FOUND,
        "require target membership for a digest read"
    );

    let source_denied = registry
        .request(Method::POST, &mount)
        .header("x-target-push", "yes")
        .send()
        .await?;
    assert_eq!(
        source_denied.status(),
        StatusCode::FORBIDDEN,
        "mount requires source pull"
    );
    let target_denied = registry
        .request(Method::POST, &mount)
        .header("x-source-pull", "yes")
        .send()
        .await?;
    assert_eq!(
        target_denied.status(),
        StatusCode::FORBIDDEN,
        "mount requires target push"
    );

    let mounted = registry
        .request(Method::POST, &mount)
        .header("x-target-push", "yes")
        .header("x-source-pull", "yes")
        .send()
        .await?;
    assert_eq!(
        mounted.status(),
        StatusCode::CREATED,
        "mount existing content"
    );
    assert_eq!(mounted.headers()[header::LOCATION], target);

    let denied = registry
        .request(Method::DELETE, &source)
        .header("x-source-pull", "yes")
        .send()
        .await?;
    assert_eq!(
        denied.status(),
        StatusCode::FORBIDDEN,
        "pull permission cannot delete"
    );
    let deleted = registry
        .request(Method::DELETE, &source)
        .header("x-delete", "yes")
        .send()
        .await?;
    assert_eq!(
        deleted.status(),
        StatusCode::ACCEPTED,
        "unlink the source blob"
    );

    let source_read = registry
        .request(Method::GET, &source)
        .header("x-source-pull", "yes")
        .send()
        .await?;
    assert_eq!(
        source_read.status(),
        StatusCode::NOT_FOUND,
        "source link is gone"
    );
    let target_read = registry.request(Method::GET, &target).send().await?;
    assert_eq!(
        target_read.status(),
        StatusCode::OK,
        "mounted link still owns the bytes"
    );
    assert_eq!(target_read.bytes().await?.as_ref(), b"shared layer");

    Ok(())
}

/// A guest index stays byte-identical and can be discovered with an attachment that arrived first.
#[tokio::test]
async fn oci_preserves_multi_platform_indexes_and_referrers() -> TestResult {
    let registry = Registry::start(|_, _, _| true).await?;

    let missing = format!("/v2/{REPOSITORY}/manifests/.invalid-tag");
    for method in [Method::GET, Method::HEAD] {
        let response = registry.request(method.clone(), &missing).send().await?;
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "{method} must report a tag that cannot exist as absent"
        );
    }

    registry.put_blob(REPOSITORY, b"{}").await?;
    let mut architectures = Vec::new();
    for architecture in ["amd64", "arm64"] {
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": descriptor(OCI_CONFIG, b"{}"),
            "layers": [],
            "annotations": { "org.example.architecture": architecture },
        }))?;
        let digest = Digest::of(&manifest);
        let response = registry
            .put_manifest(&digest.to_string(), OCI_MANIFEST, &manifest)
            .await?;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "publish {architecture} manifest"
        );

        let mut platform = descriptor(OCI_MANIFEST, &manifest);
        platform["platform"] = json!({ "os": "linux", "architecture": architecture });
        architectures.push(platform);
    }
    let index = serde_json::to_vec_pretty(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": architectures,
    }))?;
    let index_digest = Digest::of(&index);
    let signature = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": SIGNATURE,
        "config": descriptor(OCI_CONFIG, b"{}"),
        "layers": [],
        "subject": descriptor(OCI_INDEX, &index),
        "annotations": { "org.example.description": "guest signature" },
    }))?;
    let signature_digest = Digest::of(&signature);
    let signature_reference = signature_digest.to_string();

    let attached = registry
        .put_manifest(&signature_reference, OCI_MANIFEST, &signature)
        .await?;
    assert_eq!(
        attached.status(),
        StatusCode::CREATED,
        "accept referrer before subject"
    );
    assert_eq!(attached.headers()["oci-subject"], index_digest.to_string());
    let path = format!("/v2/{REPOSITORY}/referrers/{index_digest}?artifactType={SIGNATURE}");
    let response = registry.request(Method::GET, &path).send().await?;
    assert_eq!(response.status(), StatusCode::OK, "find early referrer");
    assert_eq!(response.headers()[header::CONTENT_TYPE], OCI_INDEX);
    assert_eq!(response.headers()["oci-filters-applied"], "artifactType");
    let discovered = response.json::<Value>().await?;
    assert_eq!(discovered["manifests"][0]["digest"], signature_reference);
    assert_eq!(discovered["manifests"][0]["artifactType"], SIGNATURE);
    assert_eq!(
        discovered["manifests"][0]["annotations"]["org.example.description"],
        "guest signature"
    );

    for tag in ["Z", "a", "B"] {
        let response = registry.put_manifest(tag, OCI_INDEX, &index).await?;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "publish index tag {tag}"
        );
        assert_eq!(response.headers()[CONTENT_DIGEST], index_digest.to_string());
    }

    let tags = format!("/v2/{REPOSITORY}/tags/list");
    let empty = registry
        .request(Method::GET, &format!("{tags}?n=0"))
        .send()
        .await?;
    assert!(!empty.headers().contains_key(header::LINK));
    assert_eq!(empty.json::<Value>().await?["tags"], json!([]));

    let response = registry
        .request(Method::GET, &format!("{tags}?n=2"))
        .send()
        .await?;
    let next = response.headers()[header::LINK]
        .to_str()?
        .split('>')
        .next()
        .and_then(|link| link.strip_prefix('<'))
        .expect("tag pagination URI")
        .to_owned();
    assert_eq!(response.json::<Value>().await?["tags"], json!(["a", "B"]));
    let response = registry.request(Method::GET, &next).send().await?;
    assert!(
        !response.headers().contains_key(header::LINK),
        "last page needs no continuation"
    );
    assert_eq!(response.json::<Value>().await?["tags"], json!(["Z"]));

    let response = registry
        .request(Method::GET, &format!("/v2/{REPOSITORY}/manifests/a"))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "pull the guest index by tag"
    );
    assert_eq!(response.headers()[header::CONTENT_TYPE], OCI_INDEX);
    assert_eq!(response.bytes().await?.as_ref(), index);

    let response = registry
        .request(
            Method::DELETE,
            &format!("/v2/{REPOSITORY}/manifests/{signature_digest}"),
        )
        .send()
        .await?;
    assert_eq!(
        response.status(),
        StatusCode::ACCEPTED,
        "delete the referrer manifest"
    );
    let response = registry.request(Method::GET, &path).send().await?;
    assert_eq!(response.json::<Value>().await?["manifests"], json!([]));

    Ok(())
}

/// Keeps a version bound to its original digest when a publisher retries with different bytes.
#[tokio::test]
async fn oci_rejects_changing_an_existing_version() -> TestResult {
    let registry = Registry::start(|_, _, _| true).await?;
    let first = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [],
    }))?;
    let revised = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [],
        "annotations": {
            "org.opencontainers.image.description": "different bytes",
        },
    }))?;

    for _ in 0..2 {
        let response = registry.put_manifest("v1", OCI_INDEX, &first).await?;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "first publication and identical retry succeed"
        );
    }
    let conflict = registry.put_manifest("v1", OCI_INDEX, &revised).await?;
    assert_eq!(
        conflict.status(),
        StatusCode::CONFLICT,
        "a different digest cannot reuse v1"
    );

    let response = registry
        .request(Method::GET, &format!("/v2/{REPOSITORY}/manifests/v1"))
        .send()
        .await?;
    assert_eq!(
        response.bytes().await?,
        first,
        "the original release remains readable"
    );

    Ok(())
}
