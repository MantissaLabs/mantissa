use super::config::SignaturePolicy;
use super::registry::{Descriptor, RegistrySession, registry_error, verify_bytes};
use super::{ImageError, ImageResult};

mod boot;

pub(super) use boot::BootTrust;

pub(crate) const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

enum Verifier<'a> {
    Application(&'a SignaturePolicy),
    Boot(&'a BootTrust),
}

/// Verifies signatures over the submitted index bytes, covering every selected platform digest.
pub(super) async fn verify(
    session: &RegistrySession,
    digest: &str,
    manifest: &[u8],
    policy: &SignaturePolicy,
) -> ImageResult<()> {
    if !policy.required {
        return Ok(());
    }

    verify_index(session, digest, manifest, Verifier::Application(policy))
        .await
        .map(|_| ())
}

/// Boot bundles may use an explicitly configured offline signing key. Application
/// verification keeps its existing transparency-proof requirements.
pub(super) async fn verify_boot(
    session: &RegistrySession,
    digest: &str,
    manifest: &[u8],
    trust: &BootTrust,
) -> ImageResult<Vec<u8>> {
    verify_index(session, digest, manifest, Verifier::Boot(trust)).await
}

/// Fetches bounded signature referrers and applies the trust policy for this artifact.
async fn verify_index(
    session: &RegistrySession,
    digest: &str,
    manifest: &[u8],
    verifier: Verifier<'_>,
) -> ImageResult<Vec<u8>> {
    let reference = session.reference.clone_with_digest(digest.into());
    let referrers = session
        .client
        .pull_referrers(&reference, Some(BUNDLE_MEDIA_TYPE))
        .await
        .map_err(registry_error)?;
    if referrers.manifests.len() > 32 {
        return Err(ImageError::Limit("image signature referrers".into()));
    }

    for descriptor in &referrers.manifests {
        let descriptor = Descriptor {
            digest: descriptor.digest.clone(),
            size: u64::try_from(descriptor.size)
                .map_err(|_| ImageError::Verification("signature descriptor size".into()))?,
            ..Default::default()
        };
        let reference = session
            .reference
            .clone_with_digest(descriptor.digest.clone());
        let signature = match session.manifest(&reference, Some(&descriptor)).await {
            Ok((signature, _, _)) => signature,
            Err(error) if error.retryable() || matches!(error, ImageError::Authorization(_)) => {
                return Err(error);
            }
            Err(_) => continue,
        };

        if signature
            .subject
            .as_ref()
            .is_none_or(|subject| subject.digest != digest)
            || signature.artifact_type.as_deref() != Some(BUNDLE_MEDIA_TYPE)
            || signature.layers.len() != 1
        {
            continue;
        }

        if signature.subject.as_ref().is_none_or(|subject| {
            !subject.urls.is_empty()
                || verify_bytes(manifest, &subject.digest, Some(subject.size)).is_err()
        }) {
            continue;
        }

        let layer = &signature.layers[0];
        if layer.media_type != BUNDLE_MEDIA_TYPE {
            continue;
        }

        let bundle = match session.blob(layer, 1 << 20).await {
            Ok(bundle) => bundle,
            Err(error) if error.retryable() || matches!(error, ImageError::Authorization(_)) => {
                return Err(error);
            }
            Err(_) => continue,
        };

        let permit = session
            .verification_limiter
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ImageError::Cancelled)?;

        let result = match verifier {
            Verifier::Application(policy) => {
                verify_bundle(manifest, &bundle, policy, Some(permit)).await
            }
            Verifier::Boot(trust) => trust.verify(manifest, &bundle, Some(permit)).await,
        };

        if result.is_ok() {
            return Ok(bundle);
        }
    }

    Err(ImageError::Verification(
        "image has no signature accepted by operator policy".into(),
    ))
}

#[cfg(test)]
mod tests;

/// Uses the maintained Sigstore verifier with local trust roots and no online verification step.
async fn verify_bundle(
    manifest: &[u8],
    bundle: &[u8],
    policy: &SignaturePolicy,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> ImageResult<()> {
    use sigstore_verify::trust_root::TrustedRoot;
    use sigstore_verify::types::{Bundle, DerPublicKey};
    use sigstore_verify::{PublicKeyVerificationPolicy, VerificationPolicy};

    let root_path = policy
        .trusted_root
        .as_ref()
        .ok_or_else(|| ImageError::Verification("missing signature trust root".into()))?;
    let root = super::read_file(root_path, 1 << 20)
        .await
        .map_err(|_| ImageError::Verification("read signature trust root".into()))?;
    let root = std::str::from_utf8(&root)
        .map_err(|_| ImageError::Verification("signature trust root encoding".into()))?;
    let root = TrustedRoot::from_json(root)
        .map_err(|_| ImageError::Verification("invalid signature trust root".into()))?;

    let bundle = std::str::from_utf8(bundle)
        .map_err(|_| ImageError::Verification("signature bundle encoding".into()))?;
    let bundle = Bundle::from_json(bundle)
        .map_err(|_| ImageError::Verification("invalid Sigstore bundle".into()))?;

    let mut keys = Vec::new();

    for path in &policy.public_keys {
        let pem = super::read_file(path, 64 << 10)
            .await
            .map_err(|_| ImageError::Verification("read image verification key".into()))?;
        keys.push(
            DerPublicKey::from_pem(
                std::str::from_utf8(&pem).map_err(|_| {
                    ImageError::Verification("image verification key encoding".into())
                })?,
            )
            .map_err(|_| ImageError::Verification("invalid image verification key".into()))?,
        );
    }

    let manifest = manifest.to_vec();
    let policy = policy.clone();

    tokio::task::spawn_blocking(move || {
        // A cancelled RPC must not release CPU admission while signature verification still runs.
        let _permit = permit;

        for key in keys {
            if sigstore_verify::verify_with_key(
                manifest.as_slice(),
                &bundle,
                &key,
                &PublicKeyVerificationPolicy::default(),
                &root,
            )
            .is_ok()
            {
                return Ok(());
            }
        }

        if let (Some(identity), Some(issuer)) = (policy.identity, policy.issuer) {
            let policy = VerificationPolicy::any_identity()
                .require_identity(identity)
                .require_issuer(issuer);
            if sigstore_verify::verify(manifest.as_slice(), &bundle, &policy, &root).is_ok() {
                return Ok(());
            }
        }

        Err(ImageError::Verification(
            "image signature does not match operator trust policy".into(),
        ))
    })
    .await
    .map_err(|_| ImageError::Verification("image signature verifier stopped".into()))?
}
