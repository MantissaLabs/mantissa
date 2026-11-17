use super::*;

/// Uses sigstore-rust 0.14.0's managed-key fixture and published trust root to test real verification.
#[tokio::test]
async fn image_sigstore_verifies_artifact_and_transparency_proof() {
    let directory = tempfile::tempdir().unwrap();
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/sigstore");
    let artifact = std::fs::read(fixtures.join("artifact.txt")).unwrap();
    let bundle = std::fs::read(fixtures.join("bundle.json")).unwrap();
    let policy = SignaturePolicy {
        required: true,
        trusted_root: Some(fixtures.join("trusted-root.json")),
        public_keys: vec![fixtures.join("key.pub")],
        ..Default::default()
    };

    verify_bundle(&artifact, &bundle, &policy, None)
        .await
        .unwrap();
    assert!(
        verify_bundle(b"different artifact", &bundle, &policy, None)
            .await
            .is_err()
    );

    let mut invalid: serde_json::Value = serde_json::from_slice(&bundle).unwrap();
    invalid["verificationMaterial"]["tlogEntries"] = serde_json::json!([]);
    assert!(
        verify_bundle(
            &artifact,
            &serde_json::to_vec(&invalid).unwrap(),
            &policy,
            None
        )
        .await
        .is_err()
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
            .is_err()
    );
}
