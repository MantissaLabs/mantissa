use super::super::config::RegistryConfig;
use super::*;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        let configuration = rustls::ServerConfig::builder()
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
                        assert!(header.len() <= 8192);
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

/// Private registry CAs must be explicitly configured and never disable hostname verification.
#[tokio::test]
async fn image_transport_requires_the_configured_private_ca() {
    let server =
        Https::start("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into())
            .await;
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
    let target =
        Https::start("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into())
            .await;
    let destination = &target.host;
    let source = Https::start(format!(
        "HTTP/1.1 302 Found\r\nLocation: https://{destination}/blob\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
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
    let response = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n100\r\n{}\r\n0\r\n\r\n",
        "x".repeat(256)
    );
    let server = Https::start(response).await;
    let transport = server.transport(&[&server], 128).await;
    let response = transport.send(request(&server)).await.unwrap();
    assert!(response.into_body().collect().await.is_err());

    let redirect = Https::start(
        "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .into(),
    )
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
    assert_eq!(redirect.requests.load(Ordering::Relaxed), 6);
}
