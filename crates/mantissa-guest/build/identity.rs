use std::fs;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Identifies the guest source and dependency inputs for artifact provenance.
/// Protocol compatibility is declared separately and never inferred from these bytes.
pub fn fingerprint(root: &Path, target: &str) -> io::Result<String> {
    let schema = root.join("../mantissa-protocol/schema/guest.capnp");
    println!("cargo:rerun-if-changed={}", schema.display());
    let schema = fs::read(schema)?;

    let mut digest = Sha256::new();
    digest.update(schema);
    hash_sources(root, &root.join("src"), &mut digest)?;
    hash_sources(root, &root.join("build"), &mut digest)?;
    hash_sources(
        root,
        &root.join("../mantissa-sandbox-policy/src"),
        &mut digest,
    )?;

    for path in ["Cargo.toml", "build.rs", "../../Cargo.lock"] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
        digest.update(fs::read(root.join(path))?);
    }
    digest.update(target);

    Ok(format!("{:x}", digest.finalize()))
}

/// Hashes guest and policy sources in a stable order using their workspace crate paths.
/// Including each path and content length prevents different files from sharing
/// the same hash input.
fn hash_sources(root: &Path, path: &Path, digest: &mut Sha256) -> io::Result<()> {
    println!("cargo:rerun-if-changed={}", path.display());
    let mut entries: Vec<_> = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    entries.sort();
    for entry in entries {
        if entry.is_dir() {
            hash_sources(root, &entry, digest)?;
        } else {
            let name = entry
                .strip_prefix(
                    root.parent()
                        .ok_or_else(|| io::Error::other("guest crate has no parent"))?,
                )
                .map_err(io::Error::other)?
                .as_os_str()
                .as_encoded_bytes();
            let bytes = fs::read(&entry)?;

            digest.update((name.len() as u64).to_le_bytes());
            digest.update(name);
            digest.update((bytes.len() as u64).to_le_bytes());
            digest.update(bytes);
        }
    }

    Ok(())
}
