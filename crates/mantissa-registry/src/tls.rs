use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use axum_server::tls_rustls::RustlsConfig;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{ContentStore, RegistryAuth, oci};

/// Configures the OCI listener independently of Mantissa's admin and peer sockets.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct ListenerConfig {
    pub bind: SocketAddr,
    pub advertised_url: Option<String>,
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
}

enum TlsSource<'a> {
    Local,
    Configured {
        origin: String,
        certificate: &'a Path,
        private_key: &'a Path,
    },
}

impl ListenerConfig {
    /// Checks the exposure requirements without opening a socket or reading private keys.
    pub fn validate(&self) -> io::Result<()> {
        self.tls_source().map(|_| ())
    }

    /// Allows automatic certificates only for loopback and keeps custom settings together.
    fn tls_source(&self) -> io::Result<TlsSource<'_>> {
        let settings = (
            self.advertised_url.as_deref(),
            self.certificate.as_deref(),
            self.private_key.as_deref(),
        );
        match settings {
            (None, None, None) if self.bind.ip().is_loopback() => Ok(TlsSource::Local),
            (Some(url), Some(certificate), Some(private_key)) => Ok(TlsSource::Configured {
                origin: https_origin(url)?,
                certificate,
                private_key,
            }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "registry requires an advertised HTTPS URL, certificate and private key for custom or external listeners",
            )),
        }
    }
}

impl Default for ListenerConfig {
    /// Uses a loopback-only HTTPS address with a persistent certificate generated locally.
    fn default() -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 6581)),
            advertised_url: None,
            certificate: None,
            private_key: None,
        }
    }
}

/// Holds a validated HTTPS listener before it is exposed to registry clients.
pub struct BoundRegistry {
    listener: TcpListener,
    endpoint: Endpoint,
    tls: RustlsConfig,
}

enum Endpoint {
    Local {
        origin: String,
        ca_certificate: PathBuf,
    },
    Advertised(String),
}

struct CloseConnections(axum_server::Handle<SocketAddr>);

impl Drop for CloseConnections {
    /// Closes accepted connections when the daemon cancels the listener task.
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

impl BoundRegistry {
    /// Loads TLS before accepting requests and derives URLs from operator settings.
    pub async fn bind(config: ListenerConfig, store: &ContentStore) -> io::Result<Self> {
        let source = config.tls_source()?;
        let listener = TcpListener::bind(config.bind)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let (endpoint, tls) = match source {
            TlsSource::Configured {
                origin,
                certificate,
                private_key,
            } => {
                let tls = RustlsConfig::from_pem_file(certificate, private_key).await?;

                (Endpoint::Advertised(origin), tls)
            }
            TlsSource::Local => {
                let root = store.0.root.clone();
                let host = addr.ip().to_string();
                let directory = tokio::task::spawn_blocking(move || provision_local(&root, host))
                    .await
                    .map_err(io::Error::other)??;

                let tls = RustlsConfig::from_pem_file(
                    directory.join("server.pem"),
                    directory.join("server-key.pem"),
                )
                .await?;

                let endpoint = Endpoint::Local {
                    origin: format!("https://{addr}"),
                    ca_certificate: directory.join("ca.crt"),
                };

                (endpoint, tls)
            }
        };

        Ok(Self {
            listener,
            endpoint,
            tls,
        })
    }

    /// Returns the HTTPS address for token requests and managed Docker pulls.
    /// Local aliases share the same token service on the bound address.
    pub fn origin(&self) -> &str {
        match &self.endpoint {
            Endpoint::Local { origin, .. } | Endpoint::Advertised(origin) => origin,
        }
    }

    /// Reports the bound address even when clients normally use an advertised name.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Identifies the generated CA so host setup can install trust for local OCI clients.
    pub fn ca_certificate(&self) -> Option<&Path> {
        match &self.endpoint {
            Endpoint::Local { ca_certificate, .. } => Some(ca_certificate),
            Endpoint::Advertised(_) => None,
        }
    }

    /// Serves only TLS requests while the daemon owns the listener task.
    pub async fn serve(self, store: ContentStore, auth: RegistryAuth) -> io::Result<()> {
        self.serve_with_handler(store, auth, None).await
    }

    /// Serves the OCI listener with repository requests delegated to the cluster.
    pub async fn serve_cluster(
        self,
        store: ContentStore,
        auth: RegistryAuth,
        handler: crate::ClusterHandler,
    ) -> io::Result<()> {
        self.serve_with_handler(store, auth, Some(handler)).await
    }

    /// Keeps listener ownership and TLS validation common to both request backends.
    async fn serve_with_handler(
        self,
        store: ContentStore,
        auth: RegistryAuth,
        handler: Option<crate::ClusterHandler>,
    ) -> io::Result<()> {
        if auth.origin() != self.origin() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "registry token audience must match the advertised HTTPS origin",
            ));
        }

        let advertised_origin = match self.endpoint {
            Endpoint::Local { .. } => None,
            Endpoint::Advertised(origin) => Some(origin),
        };
        let router = oci::authenticated_router(store, auth, handler, advertised_origin);

        let connections = CloseConnections(axum_server::Handle::new());
        axum_server::from_tcp_rustls(self.listener, self.tls)?
            .handle(connections.0.clone())
            .serve(router.into_make_service())
            .await
    }
}

/// Accepts a single HTTPS origin so client-facing URLs cannot target another path or service.
fn https_origin(value: &str) -> io::Result<String> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "registry advertised URL must be an HTTPS origin",
        )
    };
    let url = Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https" || url.host().is_none() || !url.username().is_empty() {
        return Err(invalid());
    }
    if url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err(invalid());
    }
    if url.path() != "/" {
        return Err(invalid());
    }

    Ok(url.origin().ascii_serialization())
}

/// Saves the CA and leaf in one rename so a restart sees a complete TLS identity.
fn provision_local(root: &Path, host: String) -> io::Result<PathBuf> {
    let directory = root.join("tls");
    if directory.try_exists()? {
        return Ok(directory);
    }

    let temporary = tempfile::Builder::new().prefix(".tls-").tempdir_in(root)?;
    let mut params = CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Mantissa loopback registry CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let ca = params.self_signed(&key).map_err(io::Error::other)?;
    let issuer = Issuer::new(params, key);

    let mut names = vec![
        "registry.mantissa.localhost".into(),
        "localhost".into(),
        Ipv4Addr::LOCALHOST.to_string(),
        "::1".into(),
    ];
    if !names.contains(&host) {
        names.push(host);
    }
    let mut params = CertificateParams::new(names).map_err(io::Error::other)?;
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let certificate = params.signed_by(&key, &issuer).map_err(io::Error::other)?;

    write_pem(temporary.path(), "ca.crt", &ca.pem())?;
    write_pem(temporary.path(), "server.pem", &certificate.pem())?;
    write_pem(temporary.path(), "server-key.pem", &key.serialize_pem())?;
    fs::File::open(temporary.path())?.sync_all()?;
    fs::rename(temporary.path(), &directory)?;
    fs::File::open(root)?.sync_all()?;

    Ok(directory)
}

/// Writes each PEM file privately before the complete local TLS identity is published.
fn write_pem(directory: &Path, name: &str, pem: &str) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(directory.join(name))?;
    file.write_all(pem.as_bytes())?;
    file.sync_all()
}
