use super::*;
use sigstore_verify::crypto::KeyPair;
use std::path::PathBuf;

/// Locate the sigstore-rust 0.14.0 fixtures so upgrades must verify existing signatures.
fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/images/sigstore")
        .join(name)
}

/// Trust the supplied public key for images whose log entries match the published root.
fn image_policy(public_key: PathBuf) -> SignaturePolicy {
    SignaturePolicy {
        required: true,
        trusted_root: Some(fixture("trusted-root.json")),
        public_keys: vec![public_key],
        ..Default::default()
    }
}

/// The application verifier must authenticate both the artifact and its transparency proof.
#[tokio::test]
async fn image_sigstore_verifies_artifact_and_transparency_proof() {
    let directory = tempfile::tempdir().unwrap();
    let artifact = std::fs::read(fixture("artifact.txt")).unwrap();
    let bundle = std::fs::read(fixture("bundle.json")).unwrap();
    let policy = image_policy(fixture("key.pub"));

    verify_bundle(&artifact, &bundle, &policy, None)
        .await
        .expect("accept the published signature and proof");

    assert!(
        verify_bundle(b"different artifact", &bundle, &policy, None)
            .await
            .is_err(),
        "the signature must cover the supplied artifact"
    );

    let mut invalid: serde_json::Value = serde_json::from_slice(&bundle).unwrap();
    invalid["verificationMaterial"]["tlogEntries"] = serde_json::json!([]);
    let missing_proof = serde_json::to_vec(&invalid).unwrap();

    assert!(
        verify_bundle(&artifact, &missing_proof, &policy, None)
            .await
            .is_err(),
        "an application signature needs a transparency proof"
    );

    let untrusted = directory.path().join("root.json");
    let root = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "tlogs": [],
        "certificateAuthorities": [],
        "ctlogs": [],
        "timestampAuthorities": [],
    });
    std::fs::write(&untrusted, serde_json::to_vec(&root).unwrap()).unwrap();
    let policy = SignaturePolicy {
        trusted_root: Some(untrusted),
        ..policy
    };

    assert!(
        verify_bundle(&artifact, &bundle, &policy, None)
            .await
            .is_err(),
        "the configured trust root must authenticate the log"
    );
}

/// During key rotation, the original signer can appear after the new key in the policy.
#[tokio::test]
async fn image_signature_checks_each_configured_key() {
    let directory = tempfile::tempdir().unwrap();
    let artifact = std::fs::read(fixture("artifact.txt")).unwrap();
    let bundle = std::fs::read(fixture("bundle.json")).unwrap();
    let new_key = KeyPair::generate_ecdsa_p256().unwrap();
    let public_key = directory.path().join("new.pub");
    std::fs::write(&public_key, new_key.public_key_der().unwrap().to_pem()).unwrap();
    let mut policy = image_policy(public_key);

    assert!(
        verify_bundle(&artifact, &bundle, &policy, None)
            .await
            .is_err(),
        "a valid proof cannot authorize an untrusted signer"
    );

    policy.public_keys.push(fixture("key.pub"));
    verify_bundle(&artifact, &bundle, &policy, None)
        .await
        .expect("the second key signed this image");
}

/// Guest approval must reject P-256 keys even when they are valid for application images.
#[test]
fn guest_verifier_rejects_p256_keys() {
    let key = KeyPair::generate_ecdsa_p256().unwrap();
    let public = key.public_key_der().unwrap();

    assert!(
        BootTrust::from_public_key(&public).is_err(),
        "guest approval requires an ML-DSA-65 key"
    );
}

/// An offline signature can authorize a guest index without relaxing image verification.
#[tokio::test]
async fn offline_boot_signature_cannot_authorize_an_application_image() {
    let directory = tempfile::tempdir().unwrap();
    let public_key = directory.path().join("boot.pub");
    let index = b"published guest index";
    let bundle = crate::images::fixtures::sign_boot_index(index, &public_key);

    let policy = image_policy(public_key);
    let trust = BootTrust::load(&policy).await.unwrap();
    trust
        .verify(index, &bundle, None)
        .await
        .expect("the configured boot key signed this index");

    assert!(
        verify_bundle(index, &bundle, &policy, None).await.is_err(),
        "the same key and bytes still require a transparency proof for application images"
    );
}
