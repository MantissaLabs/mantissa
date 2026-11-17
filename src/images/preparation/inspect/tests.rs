use super::*;
use crate::images::preparation::Layer;
use std::io::Write;

/// Builds one in-memory layer so parser tests never need umoci or root privileges.
fn layer(
    path: &str,
    link: Option<(&str, tar::EntryType)>,
    attributes: &[(&str, &[u8])],
) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());

    if !attributes.is_empty() {
        archive
            .append_pax_extensions(attributes.iter().copied())
            .unwrap();
    }

    let mut header = tar::Header::new_gnu();
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_mode(0o644);

    if let Some((target, kind)) = link {
        header.set_entry_type(kind);
        header.set_link_name(target).unwrap();
        header.set_size(0);
    } else {
        header.set_size(b"hello".len() as u64);
    }

    // The normal path setter rejects escaping paths. Write the named TAR field
    // directly so these fixtures can check Mantissa's own path validation.
    let name = &mut header.as_old_mut().name;
    assert!(
        path.len() < name.len(),
        "fixture path exceeds the TAR name field"
    );
    name.fill(0);
    name[..path.len()].copy_from_slice(path.as_bytes());
    header.set_cksum();

    let contents = if link.is_none() {
        &b"hello"[..]
    } else {
        &b""[..]
    };
    archive.append(&header, contents).unwrap();

    archive.into_inner().unwrap()
}

/// Writes source bytes under their verified digest and returns the host inspection request.
fn fixture_request(directory: &Path, bytes: &[u8], gzip: bool) -> Request {
    let stored = if gzip {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    } else {
        bytes.to_vec()
    };
    let digest = format!("sha256:{:x}", Sha256::digest(&stored));
    std::fs::write(directory.join(digest.trim_start_matches("sha256:")), stored).unwrap();

    Request {
        layers: vec![Layer {
            digest,
            diff_id: format!("sha256:{:x}", Sha256::digest(bytes)),
            gzip,
        }],
        max_expanded_bytes: 1 << 20,
        max_inodes: 128,
        disk_bytes: 0,
        disk_inodes: 0,
        filesystem_uuid: String::new(),
        umoci: "umoci".into(),
        mke2fs: "mke2fs".into(),
    }
}

/// Plain and gzip descriptors must produce the same verified expansion and inode counts.
#[test]
fn layer_encoding_and_diff_ids_are_verified() {
    let directory = tempfile::tempdir().unwrap();
    let bytes = layer("safe", None, &[]);

    for gzip in [false, true] {
        let mut request = fixture_request(directory.path(), &bytes, gzip);

        let inspection = inspect_layers(&request, directory.path()).unwrap();

        assert_eq!(inspection.file_bytes, 5);
        assert_eq!(inspection.inodes, 1);

        request.layers[0].diff_id = format!("sha256:{}", "00".repeat(32));

        assert!(
            inspect_layers(&request, directory.path()).is_err(),
            "accepted a mismatched diff ID with gzip={gzip}"
        );
    }
}

/// Layer paths and hard links cannot name a host path outside the isolated application root.
#[test]
fn escaping_paths_and_hard_links_are_rejected() {
    let directory = tempfile::tempdir().unwrap();

    for path in ["../outside", "/absolute", "a/../../outside"] {
        let request = fixture_request(directory.path(), &layer(path, None, &[]), false);
        assert!(
            inspect_layers(&request, directory.path()).is_err(),
            "accepted {path}"
        );
    }

    let request = fixture_request(
        directory.path(),
        &layer("safe", Some(("../outside", tar::EntryType::Link)), &[]),
        false,
    );

    assert!(
        inspect_layers(&request, directory.path()).is_err(),
        "accepted a hard link outside the application root"
    );

    let request = fixture_request(
        directory.path(),
        &layer("safe", Some(("/etc/data", tar::EntryType::Symlink)), &[]),
        false,
    );

    inspect_layers(&request, directory.path())
        .expect("absolute symlink targets stay inside the guest root");
}

/// Compressed expansion and inode exhaustion fail during inspection, before layer application.
#[test]
fn layer_resource_limits_are_enforced() {
    let directory = tempfile::tempdir().unwrap();
    let mut request = fixture_request(directory.path(), &layer("safe", None, &[]), true);
    request.max_expanded_bytes = 4;

    assert!(
        inspect_layers(&request, directory.path()).is_err(),
        "expanded layer exceeded its byte limit"
    );

    request.max_expanded_bytes = 1 << 20;
    request.max_inodes = 0;

    assert!(
        inspect_layers(&request, directory.path()).is_err(),
        "layer exceeded its inode limit"
    );
}

/// Metadata the ext4 path cannot preserve must fail instead of being silently ignored.
#[test]
fn unsupported_attributes_and_sparse_metadata_are_rejected() {
    let directory = tempfile::tempdir().unwrap();

    for name in [
        "SCHILY.xattr.security.selinux",
        "SCHILY.acl.access",
        "GNU.sparse.map",
    ] {
        let request = fixture_request(
            directory.path(),
            &layer("safe", None, &[(name, b"value")]),
            false,
        );
        assert!(
            inspect_layers(&request, directory.path()).is_err(),
            "accepted {name}"
        );
    }

    let request = fixture_request(
        directory.path(),
        &layer("safe", None, &[("SCHILY.xattr.user.fixture", b"value")]),
        false,
    );

    inspect_layers(&request, directory.path()).expect("ordinary user attributes are supported");
}
