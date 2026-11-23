mod common;

use std::cell::RefCell;
use std::fs::{self, File};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use common::convergence::wait_until;
use mantissa::server::headless::HeadlessNode;
use mantissa::store::replicated::registry_catalog::StorageCandidate;
use mantissa_client::config::ClientConfig;
use mantissa_client::registry::{
    ImageImportStage, ListedImage, import_image, import_image_with_progress, list_images,
};
use mantissa_registry::{ContentStore, Descriptor, Digest, Limits, ManifestReference};

const REPOSITORY: &str = "tests/release";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const SIGNATURE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

struct LayoutFixture {
    index: Descriptor,
    signature: Descriptor,
    layers: [Descriptor; 2],
}

/// Saves an OCI descriptor alongside the exact bytes used to calculate it.
fn blob(layout: &Path, media_type: &str, bytes: &[u8]) -> Descriptor {
    let digest = Digest::of(bytes).to_string();
    fs::write(blob_path(layout, &digest), bytes).expect("write OCI fixture blob");

    Descriptor {
        media_type: media_type.to_owned(),
        digest,
        size: bytes.len() as u64,
    }
}

/// Locates a fixture blob during creation and checks that preserved content uses the same digest.
fn blob_path(layout: &Path, digest: &str) -> std::path::PathBuf {
    let name = digest
        .strip_prefix("sha256:")
        .expect("fixture SHA-256 digest");
    layout.join("blobs/sha256").join(name)
}

/// Builds a two-platform layout with a subject-linked signature and an unchanged primary index.
fn layout_fixture(layout: &Path) -> LayoutFixture {
    fs::create_dir_all(layout.join("blobs/sha256")).expect("create fixture layout");
    fs::write(
        layout.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .expect("write OCI layout version");
    let config = blob(layout, "application/vnd.oci.empty.v1+json", b"{}");
    let layers = [
        blob(
            layout,
            "application/vnd.oci.image.layer.v1.tar",
            &vec![3; 300_000],
        ),
        blob(
            layout,
            "application/vnd.oci.image.layer.v1.tar",
            b"second platform layer",
        ),
    ];
    let manifests: Vec<_> = ["amd64", "arm64"]
        .into_iter()
        .zip(layers.iter())
        .map(|(architecture, layer)| {
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": config,
                "layers": [layer],
            });
            let mut descriptor = serde_json::to_value(blob(
                layout,
                MANIFEST,
                &serde_json::to_vec(&manifest).expect("encode OCI manifest"),
            ))
            .expect("encode OCI descriptor");
            descriptor["platform"] =
                serde_json::json!({"os": "linux", "architecture": architecture});
            descriptor
        })
        .collect();
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": manifests,
    });
    let index = blob(
        layout,
        INDEX,
        &serde_json::to_vec(&index).expect("encode the exact primary index"),
    );
    let signature_layer = blob(layout, SIGNATURE, b"signed index fixture payload");
    let signature = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "artifactType": SIGNATURE,
        "subject": index,
        "config": config,
        "layers": [signature_layer],
    });
    let signature = blob(
        layout,
        MANIFEST,
        &serde_json::to_vec(&signature).expect("encode signature manifest"),
    );
    let mut named = serde_json::to_value(&index).expect("encode primary index descriptor");
    named["annotations"] = serde_json::json!({"org.opencontainers.image.ref.name": "guest"});
    let layout_index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [named, serde_json::to_value(&signature).expect("encode signature descriptor")],
    });
    fs::write(
        layout.join("index.json"),
        serde_json::to_vec(&layout_index).expect("encode archive index"),
    )
    .expect("write archive index");

    LayoutFixture {
        index,
        signature,
        layers,
    }
}

/// Packages the same fixture for the second import so retries cover both CLI source types.
fn write_archive(layout: &Path, path: &Path) {
    let file = File::create(path).expect("create OCI archive");
    let mut archive = tar::Builder::new(file);
    archive
        .append_dir_all(".", layout)
        .expect("pack OCI layout directory");
    archive.finish().expect("finish OCI archive");
}

local_test!(
    registry_import_preserves_the_release_on_both_image_holders,
    {
        let directory = tempfile::tempdir().expect("setup import fixture directory");
        let layout_path = directory.path().join("layout");
        let layout = layout_fixture(&layout_path);
        let archive = directory.path().join("guest.oci.tar");
        write_archive(&layout_path, &archive);

        let first_store = ContentStore::open(directory.path().join("first"), Limits::default())
            .expect("open first registry store");
        let second_store = ContentStore::open(directory.path().join("second"), Limits::default())
            .expect("open second registry store");
        let first = HeadlessNode::new_tcp_with_registry(first_store.clone())
            .await
            .expect("start first registry node");
        let second = HeadlessNode::new_tcp_with_registry(second_store.clone())
            .await
            .expect("start second registry node");
        let token = first.current_join_token().await.expect("read join token");
        second
            .join_anchor_addr(&first.client_addr(), &token)
            .await
            .expect("join the registry cluster");
        let topology = &first.controllers.topology;
        let view = topology.active_cluster_view();
        let catalog = topology.registry_catalog();
        let candidates = [first.id, second.id].map(|node| StorageCandidate {
            node,
            available_bytes: 1 << 30,
            failure_domain: None,
        });
        let placement = catalog
            .plan_placement(view, REPOSITORY, 1, &candidates)
            .await
            .expect("place repository on both members");
        let writer = if placement.owner == first.id {
            &second
        } else {
            &first
        };
        let socket = directory.path().join("admin.sock");
        writer
            .start_local_admin_socket_at(socket.clone())
            .await
            .expect("start the submitting member's admin socket");
        let config = ClientConfig {
            socket: Some(socket),
            ..Default::default()
        };

        assert!(
            wait_until(
                Duration::from_secs(20),
                Duration::from_millis(40),
                || async {
                    writer
                        .controllers
                        .topology
                        .registry_catalog()
                        .placements(view, REPOSITORY)
                        .is_ok_and(|placements| placements.contains(&placement))
                }
            )
            .await,
            "the submitting member learns the remote owner before import"
        );

        let destination = format!("{REPOSITORY}:v1");
        let archive_size = fs::metadata(&archive).expect("read archive size").len();
        for (source, total) in [(&layout_path, None), (&archive, Some(archive_size))] {
            let updates = Rc::new(RefCell::new(Vec::new()));
            let received = updates.clone();
            let published =
                import_image_with_progress(&config, source, &destination, move |update| {
                    received.borrow_mut().push(update);
                })
                .await
                .expect("publish the exact release through the admin socket");

            assert_eq!(published.reference, format!("cluster://{destination}"));
            assert_eq!(published.digest, layout.index.digest);
            assert_eq!(published.copies, 2);

            let updates = updates.borrow();
            let mut stages: Vec<_> = updates.iter().map(|update| update.stage).collect();
            stages.dedup();
            assert_eq!(
                stages,
                [
                    ImageImportStage::ReceivingArchive,
                    ImageImportStage::SavingCopies,
                    ImageImportStage::PublishingTag,
                ],
                "progress follows the import stages"
            );
            let received = updates
                .iter()
                .rfind(|update| update.stage == ImageImportStage::ReceivingArchive)
                .expect("receive the final archive byte count");
            assert!(
                received.bytes > 0,
                "progress counts bytes read from the archive"
            );
            assert_eq!(received.total_bytes, total);
            if let Some(total) = total {
                assert_eq!(
                    received.bytes, total,
                    "the archive cursor reaches the file size"
                );
            }
        }

        let published = list_images(&config, Some(REPOSITORY))
            .await
            .expect("list the published repository through the admin socket");
        assert_eq!(
            published,
            [ListedImage {
                reference: format!("cluster://{destination}"),
                digest: layout.index.digest.clone(),
            }],
            "the listing returns the tag and exact digest used for deployment"
        );
        assert!(
            list_images(&config, Some("tests/unrelated"))
                .await
                .expect("list a different repository")
                .is_empty(),
            "the repository filter excludes the published tag"
        );

        let primary = layout
            .index
            .digest
            .parse()
            .expect("parse fixture index digest");
        let signature = layout
            .signature
            .digest
            .parse()
            .expect("parse fixture signature digest");
        for store in [&first_store, &second_store] {
            let (digest, metadata, _) = store
                .manifest_info(REPOSITORY, ManifestReference::Tag("v1"))
                .expect("read saved release tag")
                .expect("release is saved by tag");
            assert_eq!(digest, primary);
            assert_eq!(metadata.manifests.len(), 2, "both architectures are kept");
            assert!(
                store
                    .verify_blob(REPOSITORY, primary)
                    .expect("verify unchanged index bytes")
            );
            for layer in &layout.layers {
                let digest = layer.digest.parse().expect("parse layer digest");
                assert!(
                    store
                        .verify_blob(REPOSITORY, digest)
                        .expect("verify the architecture layer")
                );
            }
            let referrers = store
                .referrers(REPOSITORY, primary, None, Some(SIGNATURE), 10)
                .expect("read attached signatures");
            assert_eq!(referrers.entries.len(), 1);
            assert_eq!(referrers.entries[0].digest, signature);
            assert!(
                store
                    .verify_blob(REPOSITORY, signature)
                    .expect("verify unchanged signature manifest bytes")
            );
        }

        let corrupt_file = blob_path(&layout_path, &layout.layers[0].digest);
        fs::write(corrupt_file, b"different layer bytes")
            .expect("corrupt a blob without renaming its file");
        let error = import_image(&config, &layout_path, "tests/corrupt:v1")
            .await
            .expect_err("reject an invalid archive before publishing its tag");
        assert!(error.to_string().contains("wrong digest"), "{error:#}");
        assert!(
            first_store
                .manifest_info("tests/corrupt", ManifestReference::Tag("v1"))
                .expect("look for a rejected release")
                .is_none()
        );
    }
);
