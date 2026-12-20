//! Local OCI fixtures keep image tests independent of public registry availability.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub const LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

#[derive(Clone)]
pub struct Artifact {
    pub manifest: Vec<u8>,
    pub digest: String,
    pub blobs: BTreeMap<String, Vec<u8>>,
}

impl Artifact {
    /// Supplies valid boot metadata for admission tests without pretending these tiny
    /// payloads can boot a guest. Privileged runtime tests use a real signed bundle.
    pub fn boot_metadata() -> Self {
        use mantissa_guest::artifact::*;

        let hash = digest(b"metadata fixture")
            .trim_start_matches("sha256:")
            .to_owned();
        let descriptor = |media: &str| Descriptor {
            media_type: media.into(),
            digest: format!("sha256:{hash}"),
            size: 1,
        };
        let architecture = std::env::consts::ARCH;
        let configuration = BootConfiguration {
            nvidia_driver: None,
            release: "test".into(),
            programs: Programs {
                architecture: architecture.into(),
                protocol: mantissa_guest::PROTOCOL.into(),
                build: hash.clone(),
                supervisor_sha256: hash.clone(),
                sandbox_session: true,
                sandbox_gpu: true,
                sandbox_sha256: hash.clone(),
            },
            kernel_version: "test".into(),
            kernel: descriptor(KERNEL_MEDIA_TYPE),
            kernel_configuration: descriptor(KERNEL_CONFIG_MEDIA_TYPE),
            initramfs: descriptor(INITRAMFS_MEDIA_TYPE),
            firecracker_versions: vec![release().unwrap().firecracker],
            components: ["linux", "mantissa-guest-init", "mantissa-sandbox-init"]
                .into_iter()
                .map(|name| Component {
                    name: name.into(),
                    version: "test".into(),
                    sha256: hash.clone(),
                })
                .collect(),
            provenance: Provenance {
                source_repository: "test".into(),
                source_revision: None,
                dependency_lock_sha256: hash,
                tools: BTreeMap::from([("builder".into(), "test".into())]),
            },
        };
        let bytes = serde_json::to_vec(&configuration).unwrap();
        let manifest = BootManifest {
            schema_version: 2,
            media_type: MANIFEST_MEDIA_TYPE.into(),
            artifact_type: ARTIFACT_TYPE.into(),
            config: Descriptor {
                media_type: CONFIG_MEDIA_TYPE.into(),
                digest: digest(&bytes),
                size: bytes.len() as u64,
            },
            layers: vec![
                configuration.kernel,
                configuration.kernel_configuration,
                configuration.initramfs,
            ],
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let index = BootIndex {
            annotations: None,
            schema_version: 2,
            media_type: INDEX_MEDIA_TYPE.into(),
            artifact_type: ARTIFACT_TYPE.into(),
            manifests: vec![PlatformManifest {
                media_type: MANIFEST_MEDIA_TYPE.into(),
                digest: digest(&manifest_bytes),
                size: manifest_bytes.len() as u64,
                platform: Platform {
                    os: "linux".into(),
                    architecture: if architecture == "aarch64" {
                        "arm64".into()
                    } else {
                        "amd64".into()
                    },
                },
            }],
        };
        let index_bytes = serde_json::to_vec(&index).unwrap();

        Self {
            digest: digest(&index_bytes),
            manifest: index_bytes,
            blobs: BTreeMap::from([
                (digest(&bytes), bytes),
                (digest(&manifest_bytes), manifest_bytes),
            ]),
        }
    }

    /// Covers source layer digests and process defaults with one immutable OCI manifest.
    pub fn new(
        architecture: &str,
        layers: Vec<Vec<u8>>,
        configuration: Value,
        docker: bool,
    ) -> Self {
        let mut blobs = BTreeMap::new();
        let mut diff_ids = Vec::new();
        let mut descriptors = Vec::new();

        for layer in layers {
            diff_ids.push(digest(&layer));
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&layer).unwrap();
            let encoded = encoder.finish().unwrap();
            descriptors.push(descriptor(
                if docker {
                    "application/vnd.docker.image.rootfs.diff.tar.gzip"
                } else {
                    LAYER
                },
                &encoded,
            ));
            blobs.insert(digest(&encoded), encoded);
        }

        let config = serde_json::to_vec(&json!({
            "architecture": architecture,
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": diff_ids,
            },
            "config": configuration,
        }))
        .unwrap();

        let manifest_type = if docker {
            "application/vnd.docker.distribution.manifest.v2+json"
        } else {
            MANIFEST
        };
        let config_type = if docker {
            "application/vnd.docker.container.image.v1+json"
        } else {
            CONFIG
        };
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": manifest_type,
            "config": descriptor(config_type, &config),
            "layers": descriptors,
        }))
        .unwrap();
        blobs.insert(digest(&config), config);

        Self {
            digest: digest(&manifest),
            manifest,
            blobs,
        }
    }

    /// Adds index descriptors without replacing their platform manifests or config blobs.
    pub fn index(images: &[(&str, &Artifact)]) -> Self {
        let mut blobs = BTreeMap::new();
        let manifests: Vec<_> = images
            .iter()
            .map(|(architecture, image)| {
                blobs.extend(image.blobs.clone());
                blobs.insert(image.digest.clone(), image.manifest.clone());
                let mut descriptor = descriptor(MANIFEST, &image.manifest);
                descriptor["platform"] = json!({
                    "os": "linux",
                    "architecture": architecture,
                });
                descriptor
            })
            .collect();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": manifests,
        }))
        .unwrap();

        Self {
            digest: digest(&manifest),
            manifest,
            blobs,
        }
    }
}

/// Gives fixture descriptors the same digest and size checks as real registry content.
pub fn descriptor(media: &str, bytes: &[u8]) -> Value {
    json!({
        "mediaType": media,
        "digest": digest(bytes),
        "size": bytes.len(),
    })
}

/// Uses content addressing so fixture corruption can be tested independently of its descriptor.
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Builds ordinary image files without executing any image-provided command on the host.
pub fn simple_layer(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());

    for (path, bytes) in files {
        append(&mut archive, path, bytes, 0o644, 0, 0, None);
    }

    archive.into_inner().unwrap()
}

/// Exercises ownership, special modes, links, sparse extents, whiteouts, and supported attributes.
pub fn filesystem_layers(payload: &[u8]) -> Vec<Vec<u8>> {
    let mut base = tar::Builder::new(Vec::new());

    // Writable agents receive sandbox grants for the workspace and both temporary directories.
    for directory in ["etc", "work", "opaque", "var", "var/tmp"] {
        append(
            &mut base,
            directory,
            b"",
            0o755,
            0,
            0,
            Some((tar::EntryType::Directory, "")),
        );
    }

    append(&mut base, "payload", payload, 0o755, 0, 0, None);
    append(
        &mut base,
        "etc/passwd",
        b"app:x:1234:5678::/work:/payload\n",
        0o644,
        0,
        0,
        None,
    );
    append(
        &mut base,
        "etc/group",
        b"app:x:5678:\nextra:x:42:app\n",
        0o644,
        0,
        0,
        None,
    );

    append(
        &mut base,
        "owned",
        b"owned-content",
        0o6755,
        1234,
        5678,
        None,
    );
    append(
        &mut base,
        "hard",
        b"",
        0o6755,
        1234,
        5678,
        Some((tar::EntryType::Link, "owned")),
    );
    append(
        &mut base,
        "symbolic",
        b"",
        0o777,
        1234,
        5678,
        Some((tar::EntryType::Symlink, "/owned")),
    );

    append(&mut base, "remove", b"deleted", 0o644, 0, 0, None);
    append(&mut base, "opaque/old", b"deleted", 0o644, 0, 0, None);

    base.append_pax_extensions([("SCHILY.xattr.user.fixture", &b"preserved"[..])])
        .unwrap();
    append(&mut base, "attribute", b"attribute", 0o644, 0, 0, None);
    let capabilities = net_bind_service_capability();
    base.append_pax_extensions([("SCHILY.xattr.security.capability", &capabilities[..])])
        .unwrap();
    append(&mut base, "capability", b"capability", 0o755, 0, 0, None);

    let sparse_tail_offset = 16 * 1024 * 1024;
    let mut sparse = tempfile::NamedTempFile::new().unwrap();
    sparse
        .as_file_mut()
        .seek(SeekFrom::Start(sparse_tail_offset))
        .unwrap();
    sparse.as_file_mut().write_all(b"tail").unwrap();
    sparse.as_file_mut().seek(SeekFrom::Start(0)).unwrap();
    // OCI layers carry ordinary file entries. Ext4 construction must retain their zero extents.
    base.sparse(false);
    base.append_file("sparse", sparse.as_file_mut()).unwrap();
    let base = base.into_inner().unwrap();

    let mut upper = tar::Builder::new(Vec::new());
    append(&mut upper, ".wh.remove", b"", 0, 0, 0, None);
    append(&mut upper, "opaque/.wh..wh..opq", b"", 0, 0, 0, None);
    append(&mut upper, "opaque/new", b"retained", 0o644, 0, 0, None);

    vec![base, upper.into_inner().unwrap()]
}

/// Encodes an effective CAP_NET_BIND_SERVICE grant in Linux's file capability format.
/// Revision 2 stores flags followed by the permitted and inheritable masks, first
/// for capabilities 0 through 31 and then for capabilities 32 through 63.
fn net_bind_service_capability() -> Vec<u8> {
    const REVISION_2: u32 = 2 << 24;
    const EFFECTIVE: u32 = 1;
    const CAP_NET_BIND_SERVICE: u32 = 10;

    let permitted = [1u32 << CAP_NET_BIND_SERVICE, 0];
    let inheritable = [0u32, 0];
    let words = [
        REVISION_2 | EFFECTIVE,
        permitted[0],
        inheritable[0],
        permitted[1],
        inheritable[1],
    ];

    words.into_iter().flat_map(u32::to_le_bytes).collect()
}

/// Keeps tar metadata explicit so host ownership and permissions cannot affect the fixture.
fn append(
    archive: &mut tar::Builder<Vec<u8>>,
    path: &str,
    bytes: &[u8],
    mode: u32,
    uid: u64,
    gid: u64,
    link: Option<(tar::EntryType, &str)>,
) {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(mode);
    header.set_uid(uid);
    header.set_gid(gid);

    if let Some((kind, target)) = link {
        header.set_entry_type(kind);
        if !target.is_empty() {
            header.set_link_name(target).unwrap();
        }
    }

    header.set_cksum();
    archive.append_data(&mut header, path, bytes).unwrap();
}

#[derive(Default)]
pub struct RegistryState {
    pub content: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    pub authorization: Mutex<Option<String>>,
    pub requests: AtomicUsize,
    pub blob_requests: AtomicUsize,
    pub requested: Notify,
    pub pause_blobs: Mutex<Option<Arc<Notify>>>,
}

pub struct Registry {
    pub host: String,
    pub state: Arc<RegistryState>,
    task: tokio::task::JoinHandle<()>,
}

impl Registry {
    /// Serves a local OCI repository whose tags and authorization can change during a test.
    pub async fn start(artifact: &Artifact) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let state = Arc::new(RegistryState::default());
        let app = axum::Router::new()
            .fallback(serve)
            .with_state(state.clone());

        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let registry = Self { host, state, task };
        registry.publish(artifact);

        registry
    }

    /// Changes a tag while keeping all old content-addressed descriptors available.
    pub fn publish(&self, artifact: &Artifact) {
        let mut content = self.state.content.lock();
        let media = serde_json::from_slice::<Value>(&artifact.manifest).unwrap()["mediaType"]
            .as_str()
            .unwrap()
            .to_string();

        for name in ["latest", artifact.digest.as_str()] {
            content.insert(
                format!("/v2/application/manifests/{name}"),
                (media.clone(), artifact.manifest.clone()),
            );
        }

        for (digest, bytes) in &artifact.blobs {
            let media = serde_json::from_slice::<Value>(bytes)
                .ok()
                .and_then(|value| {
                    value
                        .get("mediaType")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            content.insert(
                format!("/v2/application/blobs/{digest}"),
                ("application/octet-stream".into(), bytes.clone()),
            );
            if let Some(media) = media {
                content.insert(
                    format!("/v2/application/manifests/{digest}"),
                    (media, bytes.clone()),
                );
            }
        }
    }

    /// Publishes a signature through the same OCI referrers endpoint used for boot approval.
    pub fn publish_boot_signature(&self, index: &[u8], signature: Vec<u8>) {
        const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
        const EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";

        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "artifactType": BUNDLE_MEDIA_TYPE,
            "subject": descriptor(INDEX, index),
            "config": descriptor(EMPTY_CONFIG, b"{}"),
            "layers": [descriptor(BUNDLE_MEDIA_TYPE, &signature)],
        }))
        .expect("encode boot signature manifest");
        let referrers = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": [descriptor(MANIFEST, &manifest)],
        }))
        .expect("encode boot signature referrers");

        let mut content = self.state.content.lock();
        content.insert(
            format!("/v2/application/blobs/{}", digest(b"{}")),
            (EMPTY_CONFIG.into(), b"{}".to_vec()),
        );
        content.insert(
            format!("/v2/application/manifests/{}", digest(&manifest)),
            (MANIFEST.into(), manifest),
        );
        content.insert(
            format!("/v2/application/blobs/{}", digest(&signature)),
            (BUNDLE_MEDIA_TYPE.into(), signature),
        );
        content.insert(
            format!("/v2/application/referrers/{}", digest(index)),
            (INDEX.into(), referrers),
        );
    }

    /// Gives the image resolver an ordinary tagged OCI reference.
    pub fn image(&self) -> String {
        format!("{}/application:latest", self.host)
    }
}

/// Gives a test registry a signed guest index and writes the matching
/// public key where the worker will load its boot policy.
pub fn sign_boot_index(index: &[u8], public_key: &std::path::Path) -> Vec<u8> {
    use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    use sigstore_types::{DerPublicKey, SignatureBytes};
    use sigstore_verify::bundle::{BundleV03, VerificationMaterialV03};
    use sigstore_verify::types::bundle::{MessageSignature, SignatureContent};

    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("generate guest signing key");
    let der: PublicKeyX509Der = key.public_key().as_der().expect("encode guest public key");
    let pem = DerPublicKey::new(der.as_ref().to_vec()).to_pem();
    std::fs::write(public_key, pem).expect("write guest public key");

    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let written = key.sign(index, &mut signature).expect("sign guest index");
    signature.truncate(written);
    let signature = SignatureBytes::new(signature);

    BundleV03::new(
        VerificationMaterialV03::PublicKey {
            hint: String::new(),
        },
        SignatureContent::MessageSignature(MessageSignature::new(signature)),
    )
    .into_bundle()
    .to_json()
    .expect("encode boot fixture signature")
    .into_bytes()
}

impl Drop for Registry {
    /// Stops only this test's HTTP listener when its fixture leaves scope.
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Implements the registry read endpoints and Basic challenge needed by the upstream OCI client.
async fn serve(State(state): State<Arc<RegistryState>>, request: Request) -> Response {
    state.requests.fetch_add(1, Ordering::Relaxed);
    let expected = state.authorization.lock().clone();
    if expected.is_some_and(|expected| {
        request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            != Some(expected.as_str())
    }) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"fixture\"")],
            "denied",
        )
            .into_response();
    }

    let path = request.uri().path();
    if path == "/v2/" {
        return StatusCode::OK.into_response();
    }

    if path.contains("/blobs/") {
        state.blob_requests.fetch_add(1, Ordering::Relaxed);
        let pause = state.pause_blobs.lock().clone();
        if let Some(pause) = pause {
            state.requested.notify_one();
            pause.notified().await;
        }
    }

    let value = state.content.lock().get(path).cloned();
    match value {
        Some((media, bytes)) => (
            [
                (header::CONTENT_TYPE, media),
                (
                    header::HeaderName::from_static("docker-content-digest"),
                    digest(&bytes),
                ),
            ],
            Body::from(Bytes::from(bytes)),
        )
            .into_response(),
        None if path.contains("/referrers/") => (
            [(header::CONTENT_TYPE, INDEX)],
            json!({
                "schemaVersion": 2,
                "mediaType": INDEX,
                "manifests": [],
            })
            .to_string(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
