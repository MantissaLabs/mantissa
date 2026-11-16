#[path = "build/identity.rs"]
mod identity;

/// Records the guest build inputs for reporting provenance during its handshake.
fn main() -> std::io::Result<()> {
    let root = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("guest manifest directory"),
    );
    let target = std::env::var("TARGET").expect("guest target");

    let build = identity::fingerprint(&root, &target)?;

    println!("cargo:rustc-env=MANTISSA_GUEST_BUILD={build}");

    Ok(())
}
