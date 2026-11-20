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
}

enum BootVerifier {
    Keys(Vec<VerificationKey>),
    Certificate(Box<Verifier>, VerificationPolicy),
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
            )
        } else {
            let mut keys = Vec::new();

            for path in &policy.public_keys {
                let bytes = crate::images::read_file(path, 64 << 10)
                    .await
                    .map_err(|_| ImageError::Verification("read boot verification key".into()))?;
                let key = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|pem| DerPublicKey::from_pem(pem).ok())
                    .and_then(|key| {
                        VerificationKey::from_spki_with_scheme(&key, SigningScheme::EcdsaP256Sha256)
                            .ok()
                    })
                    .ok_or_else(|| {
                        ImageError::Verification("invalid boot verification key".into())
                    })?;
                keys.push(key);
                fingerprint.update(Sha256::digest(&bytes));
            }

            BootVerifier::Keys(keys)
        };

        Ok(Self {
            fingerprint: fingerprint.finalize().into(),
            verifier: Arc::new(verifier),
        })
    }

    /// Authorizes the exact index bytes using the trust loaded for this operation.
    pub(in crate::images) async fn verify(
        &self,
        index: &[u8],
        bundle: &[u8],
        permit: Option<OwnedSemaphorePermit>,
    ) -> ImageResult<()> {
        let verifier = self.verifier.clone();
        let index = index.to_vec();
        let bundle = bundle.to_vec();

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let bundle = std::str::from_utf8(&bundle)
                .ok()
                .and_then(|text| Bundle::from_json(text).ok())
                .ok_or_else(|| ImageError::Verification("invalid boot signature bundle".into()))?;
            let verified = match verifier.as_ref() {
                BootVerifier::Keys(keys) => verify_keys(keys, &index, &bundle),
                BootVerifier::Certificate(verifier, policy) => {
                    verifier.verify(index.as_slice(), &bundle, policy).is_ok()
                }
            };

            if !verified {
                return Err(ImageError::Verification(
                    "boot signature does not match operator trust policy".into(),
                ));
            }

            Ok(())
        })
        .await
        .map_err(|_| ImageError::Preparation("boot signature verifier stopped".into()))?
    }
}

/// Offline boot keys sign the whole index directly using a Sigstore V0.3 message signature.
fn verify_keys(keys: &[VerificationKey], index: &[u8], bundle: &Bundle) -> bool {
    if bundle.media_type != MediaType::Bundle0_3
        || !matches!(
            bundle.verification_material.content,
            VerificationMaterialContent::PublicKey(_)
        )
    {
        return false;
    }

    let SignatureContent::MessageSignature(signature) = &bundle.content else {
        return false;
    };

    signature.message_digest.is_none()
        && keys
            .iter()
            .any(|key| key.verify(index, &signature.signature).is_ok())
}
