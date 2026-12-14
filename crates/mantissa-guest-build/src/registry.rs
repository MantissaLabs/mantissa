//! Publishes signed Firecracker guests and verifies them against a trusted public key.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use der::Decode;
use futures_util::TryStreamExt;
use mantissa_guest::artifact::{
    BootConfiguration, BootIndex, BootManifest, Descriptor, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE,
};
use oci_client::client::{Certificate, CertificateEncoding, ClientConfig, Config, ImageLayer};
use oci_client::manifest::{ImageIndexEntry, OciDescriptor, OciImageManifest};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference, RegistryOperation};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sigstore_bundle::{BundleV03, VerificationMaterialV03};
use sigstore_crypto::SigningScheme;
use sigstore_types::bundle::{MessageSignature, SignatureContent, VerificationMaterialContent};
use sigstore_types::{Bundle, DerPublicKey, SignatureBytes};
use zeroize::Zeroizing;

const SIGNATURE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

mod archive;
mod referrers;
pub use archive::{unpack_signed_archive, write_signed_archive};

/// Keeps registry credentials and TLS trust scoped to one release repository.
struct BootRegistry {
    client: Client,
    reference: Reference,
    auth: RegistryAuth,
}

/// Restricts each publisher or downloader to one registry and a trusted guest signer.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub registry: String,
    pub certificate_authority: Option<PathBuf>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub verification_key: PathBuf,
}

impl Settings {
    /// Loads protected registry settings and resolves trust paths relative to the file.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = private_file(path)?;
        let mut settings: Self = serde_json::from_slice(&bytes)?;
        settings.basic_credentials()?;

        let parent = path.parent().unwrap_or(Path::new("."));

        settings.verification_key = parent.join(settings.verification_key);
        settings.certificate_authority =
            settings.certificate_authority.map(|path| parent.join(path));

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
        let reference: Reference = reference.parse().context("guest registry reference")?;
        ensure!(
            reference.registry() == self.registry,
            "configured registry does not match the boot reference"
        );

        let auth = match self.basic_credentials()? {
            Some((username, password)) => RegistryAuth::Basic(username.into(), password.into()),
            None => RegistryAuth::Anonymous,
        };
        let mut config = ClientConfig::default();
        if let Some(path) = &self.certificate_authority {
            config.extra_root_certificates.push(Certificate {
                encoding: CertificateEncoding::Pem,
                data: fs::read(path)?,
            });
        }

        Ok(BootRegistry {
            client: Client::new(config),
            reference,
            auth,
        })
    }
}

/// Authenticates the original guest index before accepting its boot files.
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

    sigstore_crypto::verify_signature(&key, bytes, &signature.signature, SigningScheme::MlDsa65)
        .context("guest index does not match the trusted ML-DSA-65 key")
}

/// Stores a single signature as an OCI artifact whose subject is the exact signed index.
struct BootSignature {
    manifest: Vec<u8>,
    config: Vec<u8>,
    layer: Vec<u8>,
}

/// Signs the exact OCI index bytes that workers will receive from the registry or archive.
fn sign_index(bytes: &[u8], signing_key: &Path) -> Result<SignatureBytes> {
    let pkcs8 = private_file(signing_key)?;

    // AWS-LC reads the first key and ignores trailing data. Check the entire
    // file so two concatenated keys cannot silently select the wrong signer.
    der::asn1::AnyRef::from_der(&pkcs8).context("expected a single DER signing key")?;
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &pkcs8)
        .context("expected an ML-DSA-65 signing key in PKCS#8 DER format")?;

    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let written = key
        .sign(bytes, &mut signature)
        .context("sign guest index")?;
    signature.truncate(written);

    Ok(SignatureBytes::new(signature))
}

/// Builds the OCI signature artifact for a guest index. Verify the signature
/// first so a mismatched key pair cannot produce an archive that no worker can use.
fn signature_artifact(
    bytes: &[u8],
    signing_key: &Path,
    verification_key: &Path,
) -> Result<BootSignature> {
    let signature = sign_index(bytes, signing_key)?;
    let bundle = BundleV03::new(
        VerificationMaterialV03::PublicKey {
            hint: String::new(),
        },
        SignatureContent::MessageSignature(MessageSignature::new(signature)),
    )
    .into_bundle()
    .to_json()?
    .into_bytes();
    verify_index_signature(verification_key, bytes, &bundle)?;

    let layer = ImageLayer::new(bundle, SIGNATURE_MEDIA_TYPE.into(), None);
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
        manifest: serde_json::to_vec(&manifest)?,
        config: config.data.to_vec(),
        layer: layer.data.to_vec(),
    })
}

/// Publishes the signed archive unchanged so registry and offline installations
/// trust the same index and signature. Verify both platforms before assigning the tag.
pub async fn publish(archive: &Path, destination: &str, settings: &Settings) -> Result<String> {
    let layout = tempfile::tempdir()?;
    let directory = layout.path();
    let guest = archive::read_signed_archive(archive, directory, &settings.verification_key)?;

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

    for platform in &guest.index.manifests {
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

    let immutable = reference.clone_with_digest(digest(&guest.raw_index));
    push_manifest(&client, &immutable, &guest.raw_index, INDEX_MEDIA_TYPE).await?;

    let signature = guest.signature;
    for blob in [signature.config, signature.layer] {
        let identity = digest(&blob);
        client.push_blob(&immutable, blob, &identity).await?;
    }

    let artifact = immutable.clone_with_digest(digest(&signature.manifest));
    push_manifest(&client, &artifact, &signature.manifest, MANIFEST_MEDIA_TYPE).await?;

    let registry = BootRegistry {
        client,
        reference: immutable,
        auth,
    };
    registry
        .ensure_signature_listed(&signature.manifest)
        .await?;

    let (verified_bytes, verified_index) = registry
        .read_signed_index(&settings.verification_key, artifact.digest())
        .await?;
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

/// Identifies the same signed bytes in the archive and the registry's list of attachments.
fn index_entry(bytes: &[u8], media_type: &str, artifact_type: &str) -> Result<ImageIndexEntry> {
    Ok(ImageIndexEntry {
        media_type: media_type.to_owned(),
        digest: digest(bytes),
        size: bytes.len().try_into()?,
        platform: None,
        annotations: None,
        artifact_type: Some(artifact_type.to_owned()),
    })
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
    let (raw, index) = registry
        .read_signed_index(&settings.verification_key, None)
        .await?;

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
    async fn read_signed_index(
        &self,
        verification_key: &Path,
        expected_signature: Option<&str>,
    ) -> Result<(Vec<u8>, BootIndex)> {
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

        verify_signature(self, &raw, verification_key, expected_signature).await?;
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

/// Authenticates the index before downloading any boot files. During publication
/// an older signature must not hide a missing or unreadable new signature.
async fn verify_signature(
    registry: &BootRegistry,
    bytes: &[u8],
    verification_key: &Path,
    expected_signature: Option<&str>,
) -> Result<()> {
    let BootRegistry {
        client,
        reference,
        auth,
    } = registry;
    let signatures = client
        .pull_referrers(reference, Some(SIGNATURE_MEDIA_TYPE))
        .await?;
    ensure!(
        signatures.manifests.len() <= 32,
        "boot signature count limit"
    );

    let subject_digest = digest(bytes);
    for signature in signatures.manifests {
        if expected_signature.is_some_and(|digest| digest != signature.digest) {
            continue;
        }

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
        if verify_index_signature(verification_key, bytes, &raw).is_ok() {
            return Ok(());
        }
    }

    if let Some(expected) = expected_signature {
        anyhow::bail!("cannot verify published guest signature {expected}");
    }

    anyhow::bail!("boot index has no signature from the configured public key")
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
#[path = "../../../tests/common/guest_signer.rs"]
mod guest_signer;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use guest_signer::GuestSigner;

    /// Allow anonymous pulls, but never send incomplete credentials or use them at another registry.
    #[test]
    fn registry_login_requires_both_credentials_and_a_matching_host() {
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
        assert!(
            settings
                .connection("other.invalid:5000/boot/example:dev")
                .is_err(),
            "registry settings must only apply to the configured registry"
        );

        settings.username = None;
        assert!(
            settings.basic_credentials().is_err(),
            "a password without a username must fail"
        );
    }

    /// A signed guest must fail verification if either the index or the trusted key changes.
    #[test]
    fn guest_signature_requires_the_configured_key_and_unchanged_index() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let signer = GuestSigner::create(directory.path())?;
        let index = b"exact boot index";
        let artifact = signature_artifact(index, &signer.signing_key, &signer.verification_key)?;

        verify_index_signature(&signer.verification_key, index, &artifact.layer)?;
        assert!(
            verify_index_signature(&signer.verification_key, b"altered index", &artifact.layer)
                .is_err(),
            "the signature must cover the original index bytes"
        );

        let other = tempfile::tempdir()?;
        let unrelated = GuestSigner::create(other.path())?;
        assert!(
            signature_artifact(index, &signer.signing_key, &unrelated.verification_key).is_err(),
            "packaging must fail if workers would receive the wrong public key"
        );

        Ok(())
    }

    /// A valid signature from a different algorithm must never authorize a guest.
    #[test]
    fn guest_verification_rejects_p256_signatures() {
        let directory = tempfile::tempdir().unwrap();
        let key = sigstore_crypto::KeyPair::generate_ecdsa_p256().unwrap();
        let public = directory.path().join("key.pub");
        fs::write(&public, key.public_key_der().unwrap().to_pem()).unwrap();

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

        assert!(
            verify_index_signature(&public, bytes, signature.as_bytes()).is_err(),
            "the publisher accepted a P-256 guest"
        );
    }

    /// A second key appended by mistake must stop signing before an archive is created.
    #[test]
    fn guest_signing_rejects_multiple_private_keys() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let signer = GuestSigner::create(directory.path())?;
        let key = private_file(&signer.signing_key)?;
        fs::write(&signer.signing_key, key.repeat(2))?;

        assert!(
            sign_index(b"guest index", &signer.signing_key).is_err(),
            "signing must reject a file with two PKCS#8 keys"
        );

        Ok(())
    }

    /// Rejects guest signing material exposed to other users on the machine.
    #[test]
    fn guest_signing_requires_private_file_permissions() {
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
