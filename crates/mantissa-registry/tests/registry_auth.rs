use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use mantissa_registry::{
    Action, BoundRegistry, ContentStore, Digest, GrantSpec, Limits, ListenerConfig, RegistryAuth,
};
use parking_lot::RwLock;
use reqwest::{Client, Response, StatusCode, header};
use serde_json::Value;
use tokio::task::JoinHandle;
use uuid::Uuid;

const VIEW: &str = "test-cluster@1";
const REPOSITORY: &str = "apps/demo";
const PRIVATE_REPOSITORY: &str = "apps/private";
const BLOB: &[u8] = b"verified application layer";

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Registry {
    client: Client,
    url: String,
    origin: String,
    task: JoinHandle<std::io::Result<()>>,
}

impl Registry {
    /// Starts a single member that both issues and verifies its own registry tokens.
    async fn standalone(
        store: &ContentStore,
        root: &Path,
        config: ListenerConfig,
        view: Arc<RwLock<&'static str>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[1; 32]);
        let issuer = Uuid::new_v4();

        Self::start(
            store.clone(),
            config,
            &root.join("tls/ca.crt"),
            (issuer, &signing_key),
            view,
            vec![(issuer, signing_key.verifying_key().to_bytes())],
        )
        .await
    }

    /// Starts an HTTPS server with only its fixture CA trusted by the client.
    async fn start(
        store: ContentStore,
        config: ListenerConfig,
        ca: &Path,
        identity: (Uuid, &SigningKey),
        view: Arc<RwLock<&'static str>>,
        trusted_keys: Vec<(Uuid, [u8; 32])>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let server = BoundRegistry::bind(config, &store).await?;
        let address = server.local_addr()?;
        let url = format!("https://{address}");
        let origin = server.origin().to_owned();
        let auth = RegistryAuth::new(
            store.clone(),
            origin.clone(),
            identity.0,
            identity.1,
            move || view.read().to_string(),
            move |requested| {
                trusted_keys
                    .iter()
                    .find(|(id, _)| requested == *id)
                    .map(|(_, key)| *key)
            },
        )?;

        // Keep TLS hostname verification independent of the test host's DNS and proxy settings.
        let certificate = reqwest::Certificate::from_pem(&fs::read(ca)?)?;
        let client = Client::builder()
            .no_proxy()
            .resolve("registry.mantissa.localhost", address)
            .resolve("localhost", address)
            .tls_certs_only([certificate])
            .build()?;
        let task = tokio::spawn(server.serve(store, auth));

        Ok(Self {
            client,
            url,
            origin,
            task,
        })
    }

    /// Sends the saved login secret to the advertised registry's exchange endpoint.
    async fn exchange(&self, password: &str, scopes: &[&str]) -> Result<Response, reqwest::Error> {
        let mut params = vec![("service", self.origin.as_str())];
        params.extend(scopes.iter().map(|scope| ("scope", *scope)));

        self.client
            .get(format!("{}/token", self.url))
            .query(&params)
            .basic_auth("mantissa", Some(password))
            .send()
            .await
    }

    /// Obtains a fresh access token while keeping the OCI client's expiry response visible.
    async fn access(&self, password: &str, scopes: &[&str]) -> Result<Value, reqwest::Error> {
        self.exchange(password, scopes)
            .await?
            .error_for_status()?
            .json()
            .await
    }

    /// Reads a known digest through the authenticated HTTP listener.
    async fn pull_blob(&self, token: &str, digest: Digest) -> Result<Response, reqwest::Error> {
        self.client
            .get(format!("{}/v2/{REPOSITORY}/blobs/{digest}", self.url))
            .bearer_auth(token)
            .send()
            .await
    }
}

impl Drop for Registry {
    /// Stops the fixture listener before its state directory is removed.
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Creates grants with an exact set of actions so each test can exercise denied permissions.
fn publisher() -> GrantSpec {
    GrantSpec {
        repositories: [REPOSITORY.to_string()].into(),
        actions: [Action::Push, Action::Pull].into(),
        expires_at: unix_time() + 3600,
    }
}

/// Computes expiry relative to the current Unix time without waiting for clocks in a test.
fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_secs()
}

/// Lets each test reserve an independent loopback port through the actual TLS listener.
fn loopback() -> ListenerConfig {
    ListenerConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ..ListenerConfig::default()
    }
}

/// Extracts the access token while preserving useful assertions for a rejected exchange.
fn access_token(response: &Value) -> &str {
    response["token"]
        .as_str()
        .expect("exchange returns an access token")
}

/// Docker must be able to finish an upload under the name it used to log in.
#[tokio::test]
async fn local_registry_preserves_the_hostname_used_to_start_an_upload() -> TestResult {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("registry");
    let store = ContentStore::open(&root, Limits::default())?;
    let view = Arc::new(RwLock::new(VIEW));
    let registry = Registry::standalone(&store, &root, loopback(), view).await?;

    let (_, password) = store.create_grant(VIEW, publisher())?;
    let response = registry
        .access(&password, &["repository:apps/demo:pull,push"])
        .await?;
    let token = access_token(&response);

    let mut origin = reqwest::Url::parse(&registry.url)?;
    for host in ["registry.mantissa.localhost", "localhost", "127.0.0.1"] {
        origin.set_host(Some(host))?;
        let uploads = origin.join(&format!("/v2/{REPOSITORY}/blobs/uploads/"))?;
        let start = registry
            .client
            .post(uploads)
            .bearer_auth(token)
            .send()
            .await?;

        assert_eq!(
            start.status(),
            StatusCode::ACCEPTED,
            "start upload through {host}"
        );
        let upload = origin.join(start.headers()[header::LOCATION].to_str()?)?;
        assert_eq!(
            upload.origin(),
            origin.origin(),
            "upload changed the origin for {host}"
        );

        // Distinct content forces each name to exercise a fresh upload.
        let digest = Digest::of(host.as_bytes());
        let finish = registry
            .client
            .put(upload)
            .query(&[("digest", digest.to_string())])
            .bearer_auth(token)
            .body(host)
            .send()
            .await?;

        assert_eq!(
            finish.status(),
            StatusCode::CREATED,
            "finish upload through {host}"
        );
        let blob = origin.join(finish.headers()[header::LOCATION].to_str()?)?;
        assert_eq!(
            blob.origin(),
            origin.origin(),
            "blob location changed the origin for {host}"
        );

        let pull = registry.client.get(blob).bearer_auth(token).send().await?;
        assert_eq!(pull.status(), StatusCode::OK, "pull through {host}");
        assert_eq!(
            pull.text().await?,
            host,
            "read the blob uploaded through {host}"
        );
    }

    Ok(())
}

/// Exercises the advertised URL, repository permissions and revocation on a configured listener.
#[tokio::test]
async fn registry_enforces_grants_on_every_oci_operation() -> TestResult {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("registry");
    let store = ContentStore::open(&root, Limits::default())?;

    // Generate a test certificate, then advertise a different address from
    // the one the client connects to. Login and upload URLs must use it.
    drop(BoundRegistry::bind(loopback(), &store).await?);

    let advertised = "https://registry.example.org:6581";
    let config = ListenerConfig {
        advertised_url: Some(advertised.into()),
        certificate: Some(root.join("tls/server.pem")),
        private_key: Some(root.join("tls/server-key.pem")),
        ..loopback()
    };
    let view = Arc::new(RwLock::new(VIEW));
    let registry = Registry::standalone(&store, &root, config, view.clone()).await?;

    let (grant, password) = store.create_grant(VIEW, publisher())?;
    let ping = registry
        .client
        .get(format!("{}/v2/", registry.url))
        .send()
        .await?;
    assert_eq!(
        ping.status(),
        StatusCode::UNAUTHORIZED,
        "ping challenges unauthenticated clients"
    );
    let challenge = ping.headers()[header::WWW_AUTHENTICATE].to_str()?;
    assert!(
        challenge.contains(&format!("realm=\"{advertised}/token\"")),
        "login must use the advertised URL"
    );

    let response = registry
        .access(
            &password,
            &[
                "repository:apps/demo:pull,push,delete",
                "repository:apps/private:pull",
            ],
        )
        .await?;
    assert_eq!(
        response["expires_in"], 300,
        "access tokens last at most five minutes"
    );
    let token = access_token(&response);
    let digest = Digest::of(BLOB);
    let uploads = format!("{}/v2/{REPOSITORY}/blobs/uploads/", registry.url);
    let publish = registry
        .client
        .post(&uploads)
        .query(&[("digest", digest.to_string())])
        .bearer_auth(token)
        .body(BLOB)
        .send()
        .await?;
    assert_eq!(
        publish.status(),
        StatusCode::CREATED,
        "publisher can write its repository"
    );
    assert_eq!(
        publish.headers()[header::LOCATION].to_str()?,
        format!("{advertised}/v2/{REPOSITORY}/blobs/{digest}"),
        "the published blob must use the advertised URL"
    );

    let pull = registry.pull_blob(token, digest).await?;
    assert_eq!(
        pull.status(),
        StatusCode::OK,
        "publisher can read its layer"
    );
    assert_eq!(pull.bytes().await?.as_ref(), BLOB);
    let delete = registry
        .client
        .delete(format!("{}/v2/{REPOSITORY}/blobs/{digest}", registry.url))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(
        delete.status(),
        StatusCode::FORBIDDEN,
        "push cannot grant delete"
    );
    let mount = registry
        .client
        .post(&uploads)
        .query(&[
            ("mount", digest.to_string()),
            ("from", PRIVATE_REPOSITORY.to_string()),
        ])
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(
        mount.status(),
        StatusCode::FORBIDDEN,
        "mount must have source pull permission"
    );

    let limited = registry
        .access(&password, &["repository:apps/demo:pull"])
        .await?;
    let denied = registry
        .client
        .post(&uploads)
        .bearer_auth(access_token(&limited))
        .send()
        .await?;
    assert_eq!(
        denied.status(),
        StatusCode::UNAUTHORIZED,
        "grant alone cannot add token scope"
    );

    *view.write() = "test-cluster@2";
    let denied = registry.pull_blob(token, digest).await?;
    assert_eq!(
        denied.status(),
        StatusCode::UNAUTHORIZED,
        "previous view tokens are rejected"
    );
    *view.write() = VIEW;

    let (_, replacement) = store.create_grant(VIEW, publisher())?;
    assert!(store.revoke_grant(VIEW, grant)?);
    let denied = registry.pull_blob(token, digest).await?;
    assert_eq!(
        denied.status(),
        StatusCode::UNAUTHORIZED,
        "revocation applies to cached bytes"
    );
    assert_eq!(
        registry.exchange(&password, &[]).await?.status(),
        StatusCode::UNAUTHORIZED,
        "revoked login cannot renew an access token"
    );
    let rotated = registry
        .access(&replacement, &["repository:apps/demo:pull"])
        .await?;
    let pull = registry.pull_blob(access_token(&rotated), digest).await?;
    assert_eq!(
        pull.status(),
        StatusCode::OK,
        "replacement grant restores access"
    );

    Ok(())
}

/// Checks that a bound external listener rejects partial TLS settings before handling requests.
#[tokio::test]
async fn registry_external_listener_requires_all_https_settings() -> TestResult {
    let directory = tempfile::tempdir()?;
    let store = ContentStore::open(directory.path().join("registry"), Limits::default())?;
    let config = ListenerConfig {
        bind: SocketAddr::from(([0, 0, 0, 0], 0)),
        ..ListenerConfig::default()
    };

    assert!(
        BoundRegistry::bind(config, &store).await.is_err(),
        "external bind without TLS is rejected"
    );

    Ok(())
}

/// Pulls from a surviving member with the issuer offline and a copy of its grant on disk.
#[tokio::test]
async fn registry_accepts_tokens_from_offline_members_in_the_same_view() -> TestResult {
    let directory = tempfile::tempdir()?;
    let issuer_root = directory.path().join("issuer");
    let survivor_root = directory.path().join("survivor");
    let issuer_store = ContentStore::open(&issuer_root, Limits::default())?;
    let (grant, password) = issuer_store.create_grant(VIEW, publisher())?;
    drop(issuer_store);

    // Prepare the two stores with the same grant. Catalog replication will supply that copy.
    fs::create_dir(&survivor_root)?;
    fs::copy(
        issuer_root.join("index.redb"),
        survivor_root.join("index.redb"),
    )?;
    let issuer_store = ContentStore::open(&issuer_root, Limits::default())?;
    let survivor_store = ContentStore::open(&survivor_root, Limits::default())?;

    let view = Arc::new(RwLock::new(VIEW));
    let issuer_key = SigningKey::from_bytes(&[1; 32]);
    let issuer_id = Uuid::new_v4();
    let issuer = (issuer_id, issuer_key.verifying_key().to_bytes());
    let ca = issuer_root.join("tls/ca.crt");
    let mut first = Registry::start(
        issuer_store,
        loopback(),
        &ca,
        (issuer_id, &issuer_key),
        view.clone(),
        vec![issuer],
    )
    .await?;
    let response = first
        .access(&password, &["repository:apps/demo:pull"])
        .await?;
    let token = access_token(&response);
    let origin = first.origin.clone();

    first.task.abort();
    let stopped = (&mut first.task)
        .await
        .expect_err("issuer listener was cancelled");
    assert!(stopped.is_cancelled());

    let digest = Digest::of(BLOB);
    let upload = survivor_store.begin_upload(REPOSITORY)?;
    let size = survivor_store
        .append_upload(REPOSITORY, upload, 0, BLOB.len() as u64, BLOB)
        .await?;
    survivor_store.finish_upload(REPOSITORY, upload, size, digest)?;

    let survivor_key = SigningKey::from_bytes(&[2; 32]);
    let survivor_id = Uuid::new_v4();
    let survivor = (survivor_id, survivor_key.verifying_key().to_bytes());
    let config = ListenerConfig {
        advertised_url: Some(origin),
        certificate: Some(issuer_root.join("tls/server.pem")),
        private_key: Some(issuer_root.join("tls/server-key.pem")),
        ..loopback()
    };
    let wrong_audience = Registry::start(
        survivor_store.clone(),
        ListenerConfig {
            advertised_url: Some("https://other-registry.example".into()),
            ..config.clone()
        },
        &ca,
        (survivor_id, &survivor_key),
        view.clone(),
        vec![issuer, survivor],
    )
    .await?;
    assert_eq!(
        wrong_audience.pull_blob(token, digest).await?.status(),
        StatusCode::UNAUTHORIZED,
        "a valid signature cannot cross registry audiences"
    );

    let untrusted = Registry::start(
        survivor_store.clone(),
        config.clone(),
        &ca,
        (survivor_id, &survivor_key),
        view.clone(),
        vec![survivor],
    )
    .await?;
    assert_eq!(
        untrusted.pull_blob(token, digest).await?.status(),
        StatusCode::UNAUTHORIZED,
        "unknown issuer is rejected even when the grant exists"
    );

    let second = Registry::start(
        survivor_store.clone(),
        config,
        &ca,
        (survivor_id, &survivor_key),
        view,
        vec![issuer, survivor],
    )
    .await?;
    let pull = second.pull_blob(token, digest).await?;
    assert_eq!(
        pull.status(),
        StatusCode::OK,
        "pull survives loss of the token issuer"
    );
    assert_eq!(pull.bytes().await?.as_ref(), BLOB);
    assert!(survivor_store.revoke_grant(VIEW, grant)?);
    assert_eq!(
        second.pull_blob(token, digest).await?.status(),
        StatusCode::UNAUTHORIZED,
        "the receiving member checks the latest grant before serving the same bytes"
    );

    Ok(())
}

/// Checks both expiry boundaries while keeping the issuing member and grant otherwise valid.
#[tokio::test]
async fn registry_rejects_expired_tokens_and_bounds_the_grant_lifetime() -> TestResult {
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    let directory = tempfile::tempdir()?;
    let root = directory.path().join("registry");
    let store = ContentStore::open(&root, Limits::default())?;
    let view = Arc::new(RwLock::new(VIEW));
    let signing_key = SigningKey::from_bytes(&[3; 32]);
    let issuer = Uuid::new_v4();
    let trusted = vec![(issuer, signing_key.verifying_key().to_bytes())];
    let registry = Registry::start(
        store.clone(),
        loopback(),
        &root.join("tls/ca.crt"),
        (issuer, &signing_key),
        view,
        trusted,
    )
    .await?;

    let lifetime = 120;
    let expiry = unix_time() + lifetime;
    let spec = GrantSpec {
        expires_at: expiry,
        ..publisher()
    };
    let (grant, password) = store.create_grant(VIEW, spec)?;
    let response = registry
        .access(&password, &["repository:apps/demo:pull"])
        .await?;
    let expires_in = response["expires_in"]
        .as_u64()
        .expect("token response includes its lifetime in seconds");
    assert!(
        expires_in <= lifetime,
        "token expiry cannot outlast the login grant"
    );

    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some("mantissa-registry+jwt".into());
    header.kid = Some(issuer.to_string());
    let key = signing_key.to_pkcs8_der()?;
    let key = EncodingKey::from_ed_der(key.as_bytes());
    let issued_at = unix_time() - 20;
    let mut claims = serde_json::json!({
        "iss": issuer,
        "sub": grant,
        "aud": registry.origin,
        "view": VIEW,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + 1,
        "access": [],
    });
    let expired = jsonwebtoken::encode(&header, &claims, &key)?;
    let ping = format!("{}/v2/", registry.url);
    let denied = registry
        .client
        .get(&ping)
        .bearer_auth(expired)
        .send()
        .await?;
    assert_eq!(
        denied.status(),
        StatusCode::UNAUTHORIZED,
        "expired JWT is denied"
    );

    claims["exp"] = serde_json::json!(expiry);
    header.typ = Some("JWT".into());
    let wrong_type = jsonwebtoken::encode(&header, &claims, &key)?;
    let denied = registry
        .client
        .get(&ping)
        .bearer_auth(wrong_type)
        .send()
        .await?;
    assert_eq!(
        denied.status(),
        StatusCode::UNAUTHORIZED,
        "other JWT types are denied"
    );

    Ok(())
}
