use std::sync::Arc;

use sha2::{Digest, Sha256};
use sigstore_verify::crypto::{SigningScheme, VerificationKey};
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::bundle::{SignatureContent, VerificationMaterialContent};
use sigstore_verify::types::{Bundle, DerPublicKey, MediaType};
use sigstore_verify::{VerificationPolicy, Verifier};
use tokio::sync::OwnedSemaphorePermit;

use super::{ImageError, ImageResult, SignaturePolicy};

/// The trust files read for one boot approval, including the identity of their contents.
pub(in crate::images) struct BootTrust {
    pub(in crate::images) fingerprint: [u8; 32],
    verifier: Arc<BootVerifier>,
    expected_signer: Option<String>,
}

enum BootVerifier {
    Keys(Vec<TrustedKey>),
    Certificate(Box<Verifier>, VerificationPolicy, String),
}

struct TrustedKey {
    signer: String,
    verifier: VerificationKey,
}

impl BootTrust {
    /// Loads the operator's trust before checking any bundle so a broken key or root
    /// file fails the whole cache check without marking its entries invalid.
    pub(in crate::images) async fn load(policy: &SignaturePolicy) -> ImageResult<Self> {
        if !policy.required {
            return Err(ImageError::Verification(
                "microVM boot bundles require signature verification".into(),
            ));
        }

        let mut fingerprint = Sha256::new();
        let verifier = if policy.public_keys.is_empty() {
            let (Some(path), Some(identity), Some(issuer)) =
                (&policy.trusted_root, &policy.identity, &policy.issuer)
            else {
                return Err(ImageError::Verification(
                    "boot certificate verification requires a trust root, identity, and issuer"
                        .into(),
                ));
            };
            let bytes = crate::images::read_file(path, 1 << 20)
                .await
                .map_err(|_| ImageError::Verification("read boot signature trust root".into()))?;
            let root = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| TrustedRoot::from_json(text).ok())
                .ok_or_else(|| {
                    ImageError::Verification("invalid boot signature trust root".into())
                })?;
            if root.certificate_authorities.is_empty()
                || root.tlogs.is_empty()
                || root.ctlogs.is_empty()
            {
                return Err(ImageError::Verification(
                    "boot signature trust root requires a certificate authority and transparency logs"
                        .into(),
                ));
            }
            let verifier = Verifier::new(&root).map_err(|_| {
                ImageError::Verification("invalid boot signature trust root".into())
            })?;

            for value in [bytes.as_slice(), identity.as_bytes(), issuer.as_bytes()] {
                fingerprint.update(Sha256::digest(value));
            }

            BootVerifier::Certificate(
                Box::new(verifier),
                VerificationPolicy::new(identity.as_str(), issuer),
                format!("{identity} via {issuer}"),
            )
        } else {
            let mut keys = Vec::new();

            for path in &policy.public_keys {
                let bytes = crate::images::read_file(path, 64 << 10)
                    .await
                    .map_err(|_| ImageError::Verification("read boot verification key".into()))?;
                let key = Self::parse_public_key(&bytes)?;
                keys.push(trusted_key(&key)?);
                fingerprint.update(Sha256::digest(&bytes));
            }

            BootVerifier::Keys(keys)
        };

        Ok(Self {
            fingerprint: fingerprint.finalize().into(),
            verifier: Arc::new(verifier),
            expected_signer: None,
        })
    }

    /// Reads the same public key format from an operator file, a release binary,
    /// or a guest approval received from another node.
    pub(in crate::images) fn parse_public_key(pem: impl AsRef<[u8]>) -> ImageResult<DerPublicKey> {
        std::str::from_utf8(pem.as_ref())
            .ok()
            .and_then(|pem| DerPublicKey::from_pem(pem).ok())
            .ok_or_else(|| ImageError::Verification("invalid boot verification key".into()))
    }

    /// Restricts verification to the public key supplied for this guest release.
    pub(in crate::images) fn from_public_key(key: &DerPublicKey) -> ImageResult<Self> {
        let key = trusted_key(key)?;

        Ok(Self {
            fingerprint: Sha256::digest(key.signer.as_bytes()).into(),
            verifier: Arc::new(BootVerifier::Keys(vec![key])),
            expected_signer: None,
        })
    }

    /// Requires the signer saved in the approval so a later change to the
    /// node's trusted keys cannot authorize a different signer for this guest.
    pub(in crate::images) fn restrict_to_signer(mut self, signer: &str) -> Self {
        let mut fingerprint = Sha256::new();
        fingerprint.update(self.fingerprint);
        fingerprint.update(signer.as_bytes());
        self.fingerprint = fingerprint.finalize().into();
        self.expected_signer = Some(signer.to_owned());

        self
    }

    /// Authorizes the exact index bytes using the trust loaded for this operation.
    pub(in crate::images) async fn verify(
        &self,
        index: &[u8],
        bundle: &[u8],
        permit: Option<OwnedSemaphorePermit>,
    ) -> ImageResult<()> {
        self.verify_and_identify_signer(index, bundle, permit)
            .await
            .map(|_| ())
    }

    /// Checks the index signature and returns the matching public key or
    /// certificate identity for the guest approval record.
    pub(in crate::images) async fn verify_and_identify_signer(
        &self,
        index: &[u8],
        bundle: &[u8],
        permit: Option<OwnedSemaphorePermit>,
    ) -> ImageResult<String> {
        let verifier = self.verifier.clone();
        let expected = self.expected_signer.clone();
        let index = index.to_vec();
        let bundle = bundle.to_vec();

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let bundle = std::str::from_utf8(&bundle)
                .ok()
                .and_then(|text| Bundle::from_json(text).ok())
                .ok_or_else(|| ImageError::Verification("invalid boot signature bundle".into()))?;
            let signer = match verifier.as_ref() {
                BootVerifier::Keys(keys) => verify_keys(keys, &index, &bundle),
                BootVerifier::Certificate(verifier, policy, identity) => verifier
                    .verify(index.as_slice(), &bundle, policy)
                    .is_ok()
                    .then(|| identity.clone()),
            };
            let Some(signer) = signer else {
                return Err(ImageError::Verification(
                    "boot signature does not match operator trust policy".into(),
                ));
            };
            if expected
                .as_ref()
                .is_some_and(|expected| expected != &signer)
            {
                return Err(ImageError::Verification(
                    "boot signature differs from the approved signer".into(),
                ));
            }

            Ok(signer)
        })
        .await
        .map_err(|_| ImageError::Preparation("boot signature verifier stopped".into()))?
    }
}

/// Identifies a public key by its DER bytes so PEM formatting cannot change signer identity.
fn trusted_key(key: &DerPublicKey) -> ImageResult<TrustedKey> {
    let verifier = VerificationKey::from_spki_with_scheme(key, SigningScheme::MlDsa65)
        .map_err(|_| ImageError::Verification("expected an ML-DSA-65 guest public key".into()))?;
    let signer = format!("sha256:{:x}", Sha256::digest(key.as_bytes()));

    Ok(TrustedKey { signer, verifier })
}

/// Offline boot keys sign the whole index directly using a Sigstore V0.3 message signature.
fn verify_keys(keys: &[TrustedKey], index: &[u8], bundle: &Bundle) -> Option<String> {
    if bundle.media_type != MediaType::Bundle0_3
        || !matches!(
            bundle.verification_material.content,
            VerificationMaterialContent::PublicKey(_)
        )
    {
        return None;
    }

    let SignatureContent::MessageSignature(signature) = &bundle.content else {
        return None;
    };

    if signature.message_digest.is_some() {
        return None;
    }

    keys.iter().find_map(|key| {
        key.verifier
            .verify(index, &signature.signature)
            .is_ok()
            .then(|| key.signer.clone())
    })
}
