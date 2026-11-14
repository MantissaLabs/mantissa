#[path = "build/identity.rs"]
mod identity;

/// Exposes matching schema and source fingerprints to the host client and guest init.
fn main() -> std::io::Result<()> {
    let root = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("guest manifest directory"),
    );
    let target = std::env::var("TARGET").expect("guest target");

    let (protocol, build) = identity::fingerprint(&root, &target)?;

    println!("cargo:rustc-env=MANTISSA_GUEST_PROTOCOL={protocol}");
    println!("cargo:rustc-env=MANTISSA_GUEST_BUILD={build}");

    Ok(())
}
