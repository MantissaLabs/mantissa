#![cfg(all(target_os = "linux", feature = "firecracker-tests"))]

mod common;
#[path = "common/guest_release_build.rs"]
mod guest_release_build;
#[path = "common/guest_signer.rs"]
mod guest_signer;

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use common::convergence::wait_until;
use guest_signer::GuestSigner;
use mantissa::server::headless::HeadlessNode;
use mantissa::store::replicated::registry_catalog::StorageCandidate;
use mantissa_client::config::ClientConfig;
use mantissa_client::registry::{GuestSelection, guest_status, install_guest};
use mantissa_registry::{ContentStore, Limits};

const REPOSITORY: &str = "mantissa/guest";

/// Builds the two platform fixtures and combines them before signing.
fn guest_layout(directory: &Path) -> std::path::PathBuf {
    let arm64 = directory.join("arm64/guest");
    let amd64 = directory.join("amd64/guest");
    fs::create_dir_all(&arm64).expect("create ARM64 fixture directory");
    fs::create_dir_all(&amd64).expect("create AMD64 fixture directory");
    guest_release_build::fixture_for_architecture(&arm64, "aarch64");
    guest_release_build::fixture_for_architecture(&amd64, "x86_64");
    let layout = directory.join("layout");
    mantissa_guest_build::bundle::index(&layout, &[&arm64, &amd64])
        .expect("combine verified platform artifacts");

    layout
}

/// Uses the local admin socket so guest verification follows the same RPC as Lima seeding.
async fn client(node: &HeadlessNode, socket: std::path::PathBuf) -> ClientConfig {
    node.start_local_admin_socket_at(socket.clone())
        .await
        .expect("start guest admin socket");
    ClientConfig {
        socket: Some(socket),
        ..Default::default()
    }
}

/// Changes a payload while retaining the digest named by the signed archive.
fn tamper_archive(source: &Path, destination: &Path, layout: &Path) {
    use mantissa_guest::artifact::{BootIndex, BootManifest};

    let index_bytes = fs::read(layout.join("index.json")).expect("read the signed guest index");
    let index: BootIndex = serde_json::from_slice(&index_bytes).expect("decode the guest index");
    let manifest = index
        .select("x86_64")
        .expect("find the AMD64 guest manifest");
    let blobs = layout.join("blobs/sha256");
    let manifest_path = blobs.join(manifest.digest.trim_start_matches("sha256:"));
    let manifest_bytes = fs::read(manifest_path).expect("read the AMD64 guest manifest");
    let manifest: BootManifest =
        serde_json::from_slice(&manifest_bytes).expect("decode the AMD64 guest manifest");
    let kernel = manifest
        .layers
        .iter()
        .find(|layer| layer.media_type == mantissa_guest::artifact::KERNEL_MEDIA_TYPE)
        .expect("find the AMD64 kernel");
    let target = Path::new("blobs/sha256").join(kernel.digest.trim_start_matches("sha256:"));
    let mut source = tar::Archive::new(File::open(source).expect("open the signed archive"));
    let mut destination =
        tar::Builder::new(File::create(destination).expect("create a tampered archive"));
    let mut changed = false;

    for entry in source.entries().expect("list the signed archive entries") {
        let mut entry = entry.expect("read the archive entry");
        let header = entry.header().clone();
        if entry.path().expect("read the entry path").as_ref() == target.as_path() {
            let mut bytes = Vec::new();
            entry
                .read_to_end(&mut bytes)
                .expect("read the kernel payload");
            bytes[0] ^= 1;
            destination
                .append(&header, bytes.as_slice())
                .expect("write the modified kernel payload");
            changed = true;
        } else {
            destination
                .append(&header, entry)
                .expect("copy the unchanged entry");
        }
    }
    destination
        .finish()
        .expect("finish the tampered guest archive");
    assert!(changed, "the archive must contain the kernel payload");
}

local_test!(
    registry_guest_install_waits_for_holders_and_preserves_the_previous_choice_on_failure,
    {
        let directory = tempfile::tempdir().expect("create guest test storage");
        let layout = guest_layout(directory.path());
        let signer = GuestSigner::create(directory.path()).expect("create guest signing keys");
        let public_key =
            fs::read_to_string(&signer.verification_key).expect("read guest public key");

        let initial = directory.path().join("initial.oci.tar");
        let digest = mantissa_guest_build::registry::write_signed_archive(
            &layout,
            &initial,
            &signer.signing_key,
            &signer.verification_key,
        )
        .expect("sign the initial release");

        // A release can add GPU support without changing the CPU boot files.
        for architecture in ["arm64", "amd64"] {
            let native = directory.path().join(architecture);
            guest_release_build::nvidia_fixture(
                &native.join("guest"),
                &native.join("guest-nvidia"),
            )
            .expect("package the NVIDIA fixture");
        }

        let pair = directory.path().join("pair");
        mantissa_guest_build::bundle::release_indexes(
            &pair,
            &directory.path().join("arm64"),
            &directory.path().join("amd64"),
        )
        .expect("pin the NVIDIA index before signing the standard index");
        let layout = pair.join("guest");
        let updated = directory.path().join("guest.oci.tar");
        let updated_digest = mantissa_guest_build::registry::write_signed_archive(
            &layout,
            &updated,
            &signer.signing_key,
            &signer.verification_key,
        )
        .expect("sign the updated release");
        assert_ne!(digest, updated_digest);
        let tampered = directory.path().join("tampered.oci.tar");
        tamper_archive(&updated, &tampered, &layout);

        let first_store = ContentStore::open(directory.path().join("first"), Limits::default())
            .expect("open first holder");
        let second_store = ContentStore::open(directory.path().join("second"), Limits::default())
            .expect("open second holder");
        let submitter_store =
            ContentStore::open(directory.path().join("submitter"), Limits::default())
                .expect("open submitter storage");
        let first = HeadlessNode::new_tcp_with_registry(first_store.clone())
            .await
            .expect("start first holder");
        let second = HeadlessNode::new_tcp_with_registry(second_store.clone())
            .await
            .expect("start second holder");
        let submitter = HeadlessNode::new_tcp_with_registry(submitter_store)
            .await
            .expect("start submitter without a Firecracker backend");
        let token = first.current_join_token().await.expect("read join token");
        second
            .join_anchor_addr(&first.client_addr(), &token)
            .await
            .expect("join the guest holder cluster");
        submitter
            .join_anchor_addr(&first.client_addr(), &token)
            .await
            .expect("join from outside the image holders");
        let view = first.controllers.topology.active_cluster_view();
        let catalog = first.controllers.topology.registry_catalog();
        let candidates = [first.id, second.id].map(|node| StorageCandidate {
            node,
            available_bytes: 1 << 30,
            failure_domain: None,
        });
        let placement = catalog
            .plan_placement(view, REPOSITORY, 1, &candidates)
            .await
            .expect("place guests on two members");
        assert!(
            wait_until(
                Duration::from_secs(20),
                Duration::from_millis(40),
                || async {
                    [&second, &submitter].into_iter().all(|node| {
                        node.controllers
                            .topology
                            .registry_catalog()
                            .placements(view, REPOSITORY)
                            .is_ok_and(|choices| choices.contains(&placement))
                    })
                }
            )
            .await,
            "the second holder and submitter learn the guest placement"
        );
        let submitting = client(&submitter, directory.path().join("submitter.sock")).await;
        let observing = client(&second, directory.path().join("second.sock")).await;
        assert!(matches!(
            guest_status(&submitting)
                .await
                .expect("read the initial selection"),
            GuestSelection::Unset
        ));

        let installed = install_guest(&submitting, &initial, Some(&public_key), true)
            .await
            .expect("install a signed offline guest from a Docker-only submitter");
        assert_eq!(installed.digest, digest);
        let observed = guest_status(&observing)
            .await
            .expect("the other holder knows the approval");
        assert!(matches!(observed, GuestSelection::Selected(release) if release.digest == digest));
        for store in [&first_store, &second_store] {
            assert!(
                store
                    .verify_blob(REPOSITORY, digest.parse().expect("parse installed digest"))
                    .expect("verify both copies of the guest index")
            );
        }

        // The build embeds the key without the final newline from the PEM file.
        let embedded_key = public_key.trim_end();
        let repeated = install_guest(&observing, &initial, Some(embedded_key), false)
            .await
            .expect("the same guest and key must agree across nodes and PEM encodings");
        assert_eq!(repeated.digest, digest);

        let other = tempfile::tempdir().expect("create separate signer directory");
        let unrelated = GuestSigner::create(other.path()).expect("create unrelated signing keys");
        let wrong_key = fs::read_to_string(unrelated.verification_key).expect("read unrelated key");
        let error = install_guest(&submitting, &updated, Some(&wrong_key), false)
            .await
            .expect_err("reject a guest whose signature does not match the supplied key");
        assert!(error.to_string().contains("signature"), "{error:#}");

        let error = install_guest(&submitting, &tampered, Some(&public_key), false)
            .await
            .expect_err("reject a guest with modified kernel bytes");
        assert!(error.to_string().contains("digest"), "{error:#}");

        let observed = guest_status(&observing)
            .await
            .expect("read the choice after rejected installation");
        assert!(matches!(observed, GuestSelection::Selected(release) if release.digest == digest));

        let seeded = install_guest(&submitting, &updated, Some(&public_key), true)
            .await
            .expect("rerun an offline seed without replacing the selected guest");
        assert_eq!(seeded.digest, digest);

        let error = install_guest(&submitting, &updated, Some(&public_key), false)
            .await
            .expect_err("reject a release missing its signed companion");
        assert!(
            error.to_string().contains("guest-nvidia.oci.tar"),
            "{error:#}"
        );

        let companion = directory.path().join("guest-nvidia.oci.tar");
        fs::copy(&initial, &companion).expect("substitute a different signed archive");
        let error = install_guest(&submitting, &updated, Some(&public_key), false)
            .await
            .expect_err("reject an unrelated archive signed by the release key");
        assert!(
            error
                .to_string()
                .contains("differs from the signed standard release"),
            "{error:#}"
        );

        let observed = guest_status(&observing)
            .await
            .expect("read the previous selection");
        assert!(matches!(observed, GuestSelection::Selected(release) if release.digest == digest));

        fs::remove_file(&companion).expect("remove the substituted archive");
        let nvidia_digest = mantissa_guest_build::registry::write_signed_archive(
            &pair.join("guest-nvidia"),
            &companion,
            &signer.signing_key,
            &signer.verification_key,
        )
        .expect("sign the expected NVIDIA companion");

        let installed = install_guest(&submitting, &updated, Some(&public_key), false)
            .await
            .expect("install an updated release on the same daemon");
        assert_eq!(installed.digest, updated_digest);
        assert_eq!(installed.nvidia_digest.as_ref(), Some(&nvidia_digest));

        let seeded = install_guest(&submitting, &initial, Some(&public_key), true)
            .await
            .expect("keep the explicitly selected guest when seeding the example");
        assert_eq!(seeded.digest, updated_digest);

        let observed = guest_status(&observing)
            .await
            .expect("read the updated choice on the other holder");
        assert!(
            matches!(observed, GuestSelection::Selected(release) if release.digest == updated_digest && release.nvidia_digest == Some(nvidia_digest))
        );
    }
);
