//! Explicit development publication and download through the local OCI registry.
//! Development signatures trust a configured key without an external signing service.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use mantissa_guest::artifact::{
    BootConfiguration, BootIndex, BootManifest, Descriptor, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE,
};
use oci_client::client::{Certificate, CertificateEncoding, ClientConfig, Config, ImageLayer};
use oci_client::manifest::{OciDescriptor, OciImageManifest};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference, RegistryOperation};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sigstore_bundle::{BundleV03, VerificationMaterialV03};
use sigstore_crypto::{KeyPair, SigningScheme};
use sigstore_types::bundle::{MessageSignature, SignatureContent, VerificationMaterialContent};
use sigstore_types::{Bundle, DerPublicKey};
use zeroize::Zeroizing;

const SIGNATURE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

mod archive;
pub use archive::{unpack_signed_archive, write_signed_archive};

/// Keeps registry credentials and TLS trust scoped to one release repository.
struct BootRegistry {
    client: Client,
    reference: Reference,
    auth: RegistryAuth,
}

/// Selects the registry, optional login, and keys used to sign and verify boot bundles.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub registry: String,
    pub certificate_authority: PathBuf,
    pub username: Option<String>,
    pub password: Option<String>,
    pub verification_key: PathBuf,
    pub signing_key: Option<PathBuf>,
}

impl Settings {
    /// Loads protected registry settings and resolves trust paths relative to the file.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = private_file(path)?;
        let mut settings: Self = serde_json::from_slice(&bytes)?;
        settings.basic_credentials()?;

        let parent = path.parent().unwrap_or(Path::new("."));

        for value in [
            &mut settings.certificate_authority,
            &mut settings.verification_key,
        ] {
            if value.is_relative() {
                *value = parent.join(&*value);
            }
        }

        if let Some(key) = &mut settings.signing_key
            && key.is_relative()
        {
            *key = parent.join(&*key);
        }

        Ok(settings)
    }

    /// Rejects incomplete logins so a missing credential cannot trigger anonymous access.
    fn basic_credentials(&self) -> Result<Option<(&str, &str)>> {
        match (self.username.as_deref(), self.password.as_deref()) {
            (None, None) => Ok(None),
            (Some(username), Some(password)) if !username.is_empty() && !password.is_empty() => {
                Ok(Some((username, password)))
            }
            _ => anyhow::bail!("registry login requires a non-empty username and password"),
        }
    }

    /// Limits the CA and login to the configured registry during publication and fetch.
    fn connection(&self, reference: &str) -> Result<BootRegistry> {
        let reference: Reference = reference.parse().context("development boot reference")?;
        ensure!(
            reference.registry() == self.registry,
            "configured registry does not match the boot reference"
        );

        let auth = match self.basic_credentials()? {
            Some((username, password)) => RegistryAuth::Basic(username.into(), password.into()),
            None => RegistryAuth::Anonymous,
        };
        let certificate = fs::read(&self.certificate_authority)?;
        let client = Client::new(ClientConfig {
            extra_root_certificates: vec![Certificate {
                encoding: CertificateEncoding::Pem,
                data: certificate,
            }],
            ..Default::default()
        });
        Ok(BootRegistry {
            client,
            reference,
            auth,
        })
    }
}

/// Checks the complete index bytes against the publisher's nominated public key.
fn verify_index_signature(key_path: &Path, bytes: &[u8], signature: &[u8]) -> Result<()> {
    let key = DerPublicKey::from_pem(&fs::read_to_string(key_path)?)?;
    let bundle = Bundle::from_json(std::str::from_utf8(signature)?)?;
    ensure!(
        bundle.media_type == sigstore_types::MediaType::Bundle0_3,
        "guest index signatures require a Sigstore v0.3 bundle"
    );
    ensure!(
        matches!(
            bundle.verification_material.content,
            VerificationMaterialContent::PublicKey(_)
        ),
        "guest publisher requires an explicit public-key signature"
    );
    let SignatureContent::MessageSignature(signature) = &bundle.content else {
        anyhow::bail!("unsupported guest signature content");
    };
    ensure!(
        signature.message_digest.is_none(),
        "guest signature must cover the complete index bytes"
    );

    // Local keys have no transparency-log entry. The maintained crypto library
    // verifies the signature over the exact index using the configured public key.
    sigstore_crypto::verify_signature(
        &key,
        bytes,
        &signature.signature,
        SigningScheme::EcdsaP256Sha256,
    )?;

    Ok(())
}

/// Stores a single signature as an OCI artifact whose subject is the exact signed index.
struct BootSignature {
    manifest: OciImageManifest,
    config: Config,
    layer: ImageLayer,
}

/// Signs the original index bytes and checks the supplied public key before producing an artifact.
fn sign_index(bytes: &[u8], signing_key: &Path, verification_key: &Path) -> Result<BootSignature> {
    let key = KeyPair::from_pkcs8_der(&private_file(signing_key)?)?;
    let bundle = BundleV03::new(
        VerificationMaterialV03::PublicKey {
            hint: String::new(),
        },
        SignatureContent::MessageSignature(MessageSignature::new(key.sign(bytes)?)),
    )
    .into_bundle();
    let signature = bundle.to_json()?.into_bytes();
    verify_index_signature(verification_key, bytes, &signature)?;

    let layer = ImageLayer::new(signature, SIGNATURE_MEDIA_TYPE.into(), None);
    let config = Config::new(
        b"{}".to_vec(),
        "application/vnd.oci.empty.v1+json".into(),
        None,
    );
    let mut manifest = OciImageManifest::build(std::slice::from_ref(&layer), &config, None);
    manifest.artifact_type = Some(SIGNATURE_MEDIA_TYPE.into());
    manifest.subject = Some(OciDescriptor {
        media_type: INDEX_MEDIA_TYPE.into(),
        digest: digest(bytes),
        size: bytes.len().try_into()?,
        ..Default::default()
    });

    Ok(BootSignature {
        manifest,
        config,
        layer,
    })
}

/// Checks the signed index and every platform at its destination before exposing the release tag.
pub async fn publish(directory: &Path, destination: &str, settings: &Settings) -> Result<String> {
    let bytes = fs::read(directory.join("index.json"))?;
    let index = crate::bundle::verify_index(directory, &bytes)?;
    let key_path = settings
        .signing_key
        .as_ref()
        .context("publishing requires a signing key")?;
    let signature = sign_index(&bytes, key_path, &settings.verification_key)?;

    let BootRegistry {
        client,
        reference,
        auth,
    } = settings.connection(destination)?;
    ensure!(
        reference.digest().is_none(),
        "publication destination must be a tag"
    );

    client
        .auth(&reference, &auth, RegistryOperation::Push)
        .await?;

    for platform in &index.manifests {
        let descriptor = platform.descriptor();
        let raw = fs::read(crate::bundle::blob_path(directory, &descriptor)?)?;
        let manifest: BootManifest = serde_json::from_slice(&raw)?;

        for descriptor in std::iter::once(&manifest.config).chain(&manifest.layers) {
            let path = crate::bundle::blob_path(directory, descriptor)?;
            client
                .push_blob(&reference, fs::read(path)?, &descriptor.digest)
                .await?;
        }

        let pushed = client
            .push_manifest_raw(
                &reference.clone_with_digest(descriptor.digest.clone()),
                raw,
                MANIFEST_MEDIA_TYPE.parse()?,
            )
            .await?;
        ensure!(
            pushed.digest == descriptor.digest,
            "published boot manifest changed"
        );
    }

    let immutable = reference.clone_with_digest(digest(&bytes));
    push_manifest(&client, &immutable, &bytes, INDEX_MEDIA_TYPE).await?;

    let BootSignature {
        manifest,
        config,
        layer,
    } = signature;
    let layer_digest = layer.sha256_digest();
    client
        .push_blob(&immutable, layer.data, &layer_digest)
        .await?;
    client
        .push_blob(&immutable, config.data, &manifest.config.digest)
        .await?;
    let signature_manifest = serde_json::to_vec(&manifest)?;
    let artifact = immutable.clone_with_digest(digest(&signature_manifest));
    push_manifest(&client, &artifact, &signature_manifest, MANIFEST_MEDIA_TYPE).await?;

    let registry = BootRegistry {
        client,
        reference: immutable,
        auth,
    };
    let (verified_bytes, verified_index) = registry.read_signed_index(settings).await?;
    let verified = tempfile::tempdir()?;
    for platform in &verified_index.manifests {
        let architecture = crate::bundle::native_architecture(&platform.platform.architecture)?;
        let directory = verified.path().join(architecture);
        registry
            .fetch_platform(&verified_bytes, &verified_index, architecture, &directory)
            .await
            .with_context(|| format!("verify published guest platform {architecture}"))?;
    }

    // The index and its signature are usable by digest before clients can find the release by tag.
    push_manifest(
        &registry.client,
        &reference,
        &verified_bytes,
        INDEX_MEDIA_TYPE,
    )
    .await?;

    Ok(registry.reference.whole())
}

/// Confirms the destination accepted the exact bytes identified by the published manifest.
async fn push_manifest(
    client: &Client,
    reference: &Reference,
    bytes: &[u8],
    media_type: &str,
) -> Result<()> {
    let expected = digest(bytes);
    let pushed = client
        .push_manifest_raw(reference, bytes.to_vec(), media_type.parse()?)
        .await?;
    ensure!(
        pushed.digest == expected,
        "published manifest digest changed"
    );

    Ok(())
}

/// Authenticates a bundle before exposing verified native files in the requested directory.
pub async fn fetch(source: &str, output: &Path, settings: &Settings) -> Result<()> {
    ensure!(!output.exists(), "boot download destination already exists");
    let registry = settings.connection(source)?;
    let (raw, index) = registry.read_signed_index(settings).await?;

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let staging = tempfile::tempdir_in(parent)?;
    registry
        .fetch_platform(&raw, &index, std::env::consts::ARCH, staging.path())
        .await?;
    fs::rename(staging.path(), output)?;

    Ok(())
}

impl BootRegistry {
    /// Checks the exact index digest and its signature before trusting any platform descriptors.
    async fn read_signed_index(&self, settings: &Settings) -> Result<(Vec<u8>, BootIndex)> {
        let expected = self
            .reference
            .digest()
            .context("boot download requires an immutable digest")?;
        let (raw, actual) = self
            .client
            .pull_manifest_raw(&self.reference, &self.auth, &[INDEX_MEDIA_TYPE])
            .await?;
        ensure!(
            raw.len() <= 1024 * 1024 && actual == expected && digest(&raw) == expected,
            "boot index identity mismatch"
        );
        verify_signature(&self.client, &self.reference, &self.auth, &raw, settings).await?;
        let index = serde_json::from_slice(&raw)?;

        Ok((raw.to_vec(), index))
    }

    /// Verifies one signed platform's full boot payload before it can be used or tagged.
    async fn fetch_platform(
        &self,
        index_bytes: &[u8],
        index: &BootIndex,
        architecture: &str,
        output: &Path,
    ) -> Result<()> {
        let platform = index.select(architecture)?;
        let selected = self.reference.clone_with_digest(platform.digest.clone());
        let (manifest_raw, _) = self
            .client
            .pull_manifest_raw(&selected, &self.auth, &[MANIFEST_MEDIA_TYPE])
            .await?;
        verify_bytes(&manifest_raw, &platform.descriptor())?;
        let manifest: BootManifest = serde_json::from_slice(&manifest_raw)?;
        manifest
            .config
            .validate(mantissa_guest::artifact::CONFIG_MEDIA_TYPE, 1024 * 1024)?;
        let configuration_raw = self
            .download_descriptor(&manifest.config, 1024 * 1024)
            .await?;
        let configuration: BootConfiguration = serde_json::from_slice(&configuration_raw)?;
        let firecracker = crate::release()?.firecracker;
        configuration.validate(architecture, &firecracker)?;
        manifest.validate(&configuration)?;

        let layout = output.join("oci");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs)?;
        fs::write(layout.join("index.json"), index_bytes)?;
        fs::write(
            blobs.join(platform.digest.trim_start_matches("sha256:")),
            &manifest_raw,
        )?;
        fs::write(
            blobs.join(manifest.config.digest.trim_start_matches("sha256:")),
            &configuration_raw,
        )?;

        for (name, descriptor) in [
            ("kernel", &configuration.kernel),
            ("kernel.config", &configuration.kernel_configuration),
            ("initramfs.cpio", &configuration.initramfs),
        ] {
            let bytes = self
                .download_descriptor(descriptor, descriptor.size)
                .await?;
            fs::write(output.join(name), &bytes)?;
            fs::write(
                blobs.join(descriptor.digest.trim_start_matches("sha256:")),
                &bytes,
            )?;
        }

        configuration.verify(output, architecture, &firecracker)?;
        fs::write(output.join("boot.json"), &configuration_raw)?;

        Ok(())
    }

    /// Downloads one boot descriptor through the repository client with its signed size limit.
    async fn download_descriptor(&self, descriptor: &Descriptor, maximum: u64) -> Result<Vec<u8>> {
        download(
            &self.client,
            &self.reference,
            &oci_descriptor(descriptor)?,
            maximum,
        )
        .await
    }
}

/// Requires a signature over the selected index from the same registry repository before
/// any payload fetch.
async fn verify_signature(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
    bytes: &[u8],
    settings: &Settings,
) -> Result<()> {
    let signatures = client
        .pull_referrers(reference, Some(SIGNATURE_MEDIA_TYPE))
        .await?;
    ensure!(
        signatures.manifests.len() <= 32,
        "boot signature count limit"
    );

    let subject_digest = digest(bytes);
    for signature in signatures.manifests {
        ensure!(
            signature.size > 0 && signature.size <= 1024 * 1024,
            "boot signature manifest size limit"
        );

        let target = reference.clone_with_digest(signature.digest.clone());
        let (raw, _) = client
            .pull_manifest_raw(&target, auth, &[MANIFEST_MEDIA_TYPE])
            .await?;
        verify_bytes(
            &raw,
            &Descriptor {
                media_type: MANIFEST_MEDIA_TYPE.into(),
                digest: signature.digest,
                size: signature.size.try_into()?,
            },
        )?;
        let manifest: OciImageManifest = serde_json::from_slice(&raw)?;
        if manifest.artifact_type.as_deref() != Some(SIGNATURE_MEDIA_TYPE) {
            continue;
        }
        let Some(subject) = &manifest.subject else {
            continue;
        };
        if subject.digest != subject_digest || subject.size != bytes.len() as i64 {
            continue;
        }
        let [layer] = manifest.layers.as_slice() else {
            continue;
        };
        if layer.media_type != SIGNATURE_MEDIA_TYPE {
            continue;
        }

        let raw = download(client, reference, layer, 1024 * 1024).await?;
        if verify_index_signature(&settings.verification_key, bytes, &raw).is_ok() {
            return Ok(());
        }
    }

    anyhow::bail!("boot index has no signature from the configured development key")
}

/// Bounds registry blob buffering and checks its complete content identity before
/// returning bytes.
async fn download(
    client: &Client,
    reference: &Reference,
    descriptor: &OciDescriptor,
    maximum: u64,
) -> Result<Vec<u8>> {
    ensure!(
        descriptor.size >= 0
            && descriptor.size as u64 <= maximum
            && descriptor.urls.as_ref().is_none_or(Vec::is_empty),
        "boot blob size or location is unsupported"
    );

    let mut stream = client.pull_blob_stream(reference, descriptor).await?;
    let mut bytes = Vec::new();

    while let Some(chunk) = stream.stream.try_next().await? {
        ensure!(
            (bytes.len() + chunk.len()) as u64 <= maximum,
            "boot blob byte limit"
        );
        bytes.extend_from_slice(&chunk);
    }

    ensure!(
        bytes.len() as i64 == descriptor.size && digest(&bytes) == descriptor.digest,
        "boot blob identity mismatch"
    );

    Ok(bytes)
}

/// Converts only validated boot descriptors to the registry library's transport
/// representation.
fn oci_descriptor(value: &Descriptor) -> Result<OciDescriptor> {
    Ok(OciDescriptor {
        media_type: value.media_type.clone(),
        digest: value.digest.clone(),
        size: value.size.try_into()?,
        ..Default::default()
    })
}

/// Rejects metadata whose bytes differ from the index's authenticated descriptor.
fn verify_bytes(bytes: &[u8], descriptor: &Descriptor) -> Result<()> {
    ensure!(
        bytes.len() as u64 == descriptor.size && digest(bytes) == descriptor.digest,
        "boot descriptor identity mismatch"
    );

    Ok(())
}

/// Keeps one canonical digest spelling across index signing, registry references, and
/// downloads.
fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Refuses exposed credentials or private keys before reading protected local
/// provisioning state.
fn private_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file()
            && metadata.permissions().mode() & 0o077 == 0
            && metadata.len() <= 64 * 1024,
        "registry settings and signing keys require a protected regular file"
    );

    Ok(Zeroizing::new(fs::read(path)?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Settings without a login support Lima, while private registries require both fields.
    #[test]
    fn registry_login_is_optional_but_must_be_complete() {
        let mut settings: Settings = serde_json::from_value(serde_json::json!({
            "registry": "registry.invalid:5000",
            "certificate_authority": "ca.crt",
            "verification_key": "boot-signing-key.pub",
        }))
        .unwrap();

        assert_eq!(settings.basic_credentials().unwrap(), None);

        settings.username = Some("publisher".into());
        assert!(
            settings.basic_credentials().is_err(),
            "a username without a password must fail"
        );

        settings.password = Some(String::new());
        assert!(
            settings.basic_credentials().is_err(),
            "an empty password must fail"
        );

        settings.password = Some("test-password".into());
        assert_eq!(
            settings.basic_credentials().unwrap(),
            Some(("publisher", "test-password"))
        );

        settings.username = None;
        assert!(
            settings.basic_credentials().is_err(),
            "a password without a username must fail"
        );
    }

    /// Development verification must depend on the configured key and exact bytes,
    /// without online proof.
    #[test]
    fn development_signature_requires_the_configured_key_and_unchanged_index() {
        let directory = tempfile::tempdir().unwrap();
        let key = KeyPair::generate_ecdsa_p256().unwrap();
        let public = directory.path().join("key.pub");
        fs::write(&public, key.public_key_der().unwrap().to_pem()).unwrap();
        let settings = Settings {
            registry: "registry.invalid:5000".into(),
            certificate_authority: directory.path().join("unused.crt"),
            username: None,
            password: None,
            verification_key: public,
            signing_key: None,
        };
        let bytes = b"exact boot index";
        let signature = BundleV03::new(
            VerificationMaterialV03::PublicKey {
                hint: String::new(),
            },
            SignatureContent::MessageSignature(MessageSignature::new(key.sign(bytes).unwrap())),
        )
        .into_bundle()
        .to_json()
        .unwrap();

        let public = &settings.verification_key;
        verify_index_signature(public, bytes, signature.as_bytes()).unwrap();
        assert!(verify_index_signature(public, b"altered index", signature.as_bytes()).is_err());
        assert!(
            settings
                .connection("other.invalid:5000/boot/example:dev")
                .is_err()
        );

        let other = directory.path().join("other.pub");
        fs::write(
            &other,
            KeyPair::generate_ecdsa_p256()
                .unwrap()
                .public_key_der()
                .unwrap()
                .to_pem(),
        )
        .unwrap();
        assert!(verify_index_signature(&other, bytes, signature.as_bytes()).is_err());
    }

    /// Rejects development signing material exposed to other users on the machine.
    #[test]
    fn development_signing_requires_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("boot-signing-key.der");
        fs::write(&path, b"private").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        assert_eq!(private_file(&path).unwrap().as_slice(), b"private");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(private_file(&path).is_err());
    }
}
