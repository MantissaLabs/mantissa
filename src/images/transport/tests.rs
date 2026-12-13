use super::super::config::RegistryConfig;
use super::*;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_REQUEST_HEADER_BYTES: usize = 8192;

struct Https {
    host: String,
    ca: tempfile::NamedTempFile,
    received: Arc<Mutex<Vec<String>>>,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Https {
    /// Serves bounded HTTP fixtures over a private self-signed TLS connection.
    async fn start(response: String) -> Self {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let configuration = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("select TLS versions for the registry fixture")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(configuration));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = format!("localhost:{}", listener.local_addr().unwrap().port());
        let ca = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca.path(), certificate.cert.pem()).unwrap();

        let received = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = received.clone();
        let count = requests.clone();

        let task = tokio::spawn(async move {
            while let Ok((connection, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let response = response.clone();
                let seen = seen.clone();
                let count = count.clone();

                tokio::spawn(async move {
                    let Ok(mut connection) = acceptor.accept(connection).await else {
                        return;
                    };

                    let mut header = Vec::new();

                    loop {
                        let mut byte = [0u8; 1];

                        if connection.read_exact(&mut byte).await.is_err() {
                            return;
                        }

                        header.push(byte[0]);
                        assert!(
                            header.len() <= MAX_REQUEST_HEADER_BYTES,
                            "fixture received an oversized HTTP request header"
                        );

                        if header.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }

                    seen.lock()
                        .push(String::from_utf8(header).unwrap().to_lowercase());
                    count.fetch_add(1, Ordering::Relaxed);

                    let _ = connection.write_all(response.as_bytes()).await;
                    let _ = connection.shutdown().await;
                });
            }
        });

        Self {
            host,
            ca,
            received,
            requests,
            task,
        }
    }

    /// Trusts only fixture certificates while keeping normal hostname and origin validation.
    async fn transport(&self, authorities: &[&Https], limit: u64) -> RegistryTransport {
        let configuration = RegistryConfig {
            certificate_authorities: authorities
                .iter()
                .map(|server| server.ca.path().into())
                .collect(),
            ..Default::default()
        };

        RegistryTransport::new(
            &self.host,
            &configuration,
            Arc::new(ImagesConfig {
                max_manifest_bytes: limit,
                ..Default::default()
            }),
            Arc::new(Semaphore::new(1)),
        )
        .await
        .unwrap()
    }
}

impl Drop for Https {
    /// Releases the listener as soon as the isolated transport fixture ends.
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Builds the same absolute request form used by the upstream OCI transport interface.
fn request(server: &Https) -> transport::Request {
    http::Request::builder()
        .uri(format!(
            "https://{}/v2/application/manifests/latest",
            server.host
        ))
        .body(Body::empty())
        .unwrap()
}

/// Keeps HTTP fixture status, headers, and payload visible separately. The raw TLS
/// server writes these bytes so transport tests can control framing and redirects.
fn http_response(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut response = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");

    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }

    response.push_str("\r\n");
    response.push_str(body);

    response
}

/// Explains retirement to new submissions while ordinary downloads use the regular OCI response.
#[tokio::test]
async fn image_admission_reports_retirement_from_the_registry() {
    let reply = http_response(
        "409 Conflict",
        &[(IMAGE_RETIRING_HEADER, "1"), ("Content-Length", "0")],
        "",
    );
    let registry = Https::start(reply).await;
    let downloads = registry.transport(&[&registry], 1024).await;
    let admission = downloads.clone().for_admission();

    let error = admission
        .send(request(&registry))
        .await
        .expect_err("retirement blocks admission");

    assert!(matches!(
        error.downcast_ref::<ImageError>(),
        Some(ImageError::Authorization(reason)) if reason == "image digest is being retired"
    ));
    let response = downloads
        .send(request(&registry))
        .await
        .expect("ordinary OCI response");

    assert_eq!(response.status(), http::StatusCode::CONFLICT);
    let requests = registry.received.lock();
    let admission_header = format!("{IMAGE_ADMISSION_HEADER}: 1");
    assert!(requests[0].contains(&admission_header));
    assert!(!requests[1].contains(IMAGE_ADMISSION_HEADER));
}

/// Preserves Docker Hub short names while limiting their token exchange to the official service.
#[tokio::test]
async fn image_transport_accepts_docker_hub_token_service_for_short_names() {
    let docker_hub_token = reqwest::Url::parse("https://auth.docker.io/token").unwrap();
    let untrusted_token_services = [
        "http://auth.docker.io/token",
        "https://auth.docker.io:444/token",
        "https://auth.docker.io.example.com/token",
    ];

    for (image, docker_hub) in [
        ("busybox:1.36", true),
        ("curlimages/curl:8.9.1", true),
        ("registry-1.docker.io/library/busybox:1.36", true),
        ("registry.example.com/library/busybox:1.36", false),
    ] {
        let reference: oci_client::Reference = image.parse().unwrap();
        let transport = RegistryTransport::new(
            reference.resolve_registry(),
            &RegistryConfig::default(),
            Arc::new(ImagesConfig::default()),
            Arc::new(Semaphore::new(1)),
        )
        .await
        .unwrap();

        assert_eq!(
            transport.credential_destination(&docker_hub_token),
            docker_hub,
            "only Docker Hub references should trust its token service by default: {image}"
        );

        for destination in untrusted_token_services {
            let url = reqwest::Url::parse(destination).unwrap();
            assert!(
                !transport.credential_destination(&url),
                "{image} must reject untrusted token service {destination}"
            );
        }
    }
}

/// Private registry CAs must be explicitly configured and never disable hostname verification.
#[tokio::test]
async fn image_transport_requires_the_configured_private_ca() {
    let server = Https::start(http_response("200 OK", &[("Content-Length", "2")], "ok")).await;
    let untrusted = server.transport(&[], 128).await;

    assert!(untrusted.send(request(&server)).await.is_err());

    let trusted = server.transport(&[&server], 128).await;
    let response = trusted.send(request(&server)).await.unwrap();

    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        b"ok"[..]
    );
}

/// Registry redirects may fetch bytes elsewhere but cannot carry login headers across origins.
#[tokio::test]
async fn image_transport_strips_redirect_credentials_and_rejects_arbitrary_auth_hosts() {
    let target = Https::start(http_response("200 OK", &[("Content-Length", "2")], "ok")).await;
    let destination = format!("https://{}/blob", target.host);
    let source = Https::start(http_response(
        "302 Found",
        &[("Location", &destination), ("Content-Length", "0")],
        "",
    ))
    .await;
    let transport = source.transport(&[&source, &target], 128).await;
    let mut request = request(&source);
    request
        .headers_mut()
        .insert(AUTHORIZATION, "Bearer secret".parse().unwrap());
    request
        .headers_mut()
        .insert(PROXY_AUTHORIZATION, "Basic secret".parse().unwrap());
    request
        .headers_mut()
        .insert(COOKIE, "secret=login".parse().unwrap());
    let response = transport.send(request).await.unwrap();
    response.into_body().collect().await.unwrap();

    assert!(source.received.lock()[0].contains("authorization: bearer secret"));
    let received = target.received.lock()[0].clone();
    assert!(!received.contains("authorization:"));
    assert!(!received.contains("cookie:"));
    assert!(!received.contains("secret"));

    let count = target.requests.load(Ordering::Relaxed);
    let request = http::Request::builder()
        .uri(format!("https://{}/token", target.host))
        .body(Body::from_bytes(Bytes::from_static(b"secret")))
        .unwrap();

    assert!(
        transport
            .send(request)
            .await
            .unwrap_err()
            .downcast_ref::<ImageError>()
            .is_some_and(|error| matches!(error, ImageError::Authorization(_)))
    );
    assert_eq!(target.requests.load(Ordering::Relaxed), count);
}

/// Byte limits apply to chunked bodies even when the server supplies no Content-Length.
#[tokio::test]
async fn image_transport_bounds_streams_and_redirect_loops() {
    let oversized_body = "x".repeat(256);
    // HTTP chunk lengths are hexadecimal and a zero-length chunk ends the body.
    let chunked_body = format!(
        "{:x}\r\n{oversized_body}\r\n0\r\n\r\n",
        oversized_body.len()
    );
    let server = Https::start(http_response(
        "200 OK",
        &[("Transfer-Encoding", "chunked")],
        &chunked_body,
    ))
    .await;
    let transport = server.transport(&[&server], 128).await;
    let response = transport.send(request(&server)).await.unwrap();

    assert!(response.into_body().collect().await.is_err());

    let redirect = Https::start(http_response(
        "302 Found",
        &[("Location", "/loop"), ("Content-Length", "0")],
        "",
    ))
    .await;
    let transport = redirect.transport(&[&redirect], 128).await;
    assert!(
        transport
            .send(request(&redirect))
            .await
            .unwrap_err()
            .downcast_ref::<ImageError>()
            .is_some_and(|error| matches!(error, ImageError::Limit(_)))
    );
    let maximum_redirects = 5;

    assert_eq!(
        redirect.requests.load(Ordering::Relaxed),
        1 + maximum_redirects,
        "initial request plus the allowed redirects"
    );
}
