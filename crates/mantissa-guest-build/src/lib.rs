//! Explicit guest artifact preparation shared by release jobs and boot tests.
//! Host builds never call this crate's build commands.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod kernel;

/// Tested source and tool versions used by both native guest build workers.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub kernel: Kernel,
    pub firecracker: String,
    pub tools: Tools,
}

/// Kernel archive identity checked before extracting the source tree.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kernel {
    pub version: String,
    pub sha256: String,
}

/// Tool versions checked before producing release artifacts.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    pub rust: String,
    pub capnp: String,
    pub gcc: String,
    pub binutils: String,
    pub make: String,
}

/// Identifies the static guest executables selected independently of the host build.
/// Packagers verify these bytes before including them in a boot bundle.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub architecture: String,
    pub protocol: String,
    pub build: String,
    pub supervisor_sha256: String,
    pub sandbox_sha256: String,
}

impl Manifest {
    /// Loads the build manifest that accompanies the two static guest executables.
    pub fn load(directory: &Path) -> Result<Self> {
        let bytes = fs::read(directory.join("manifest.json")).context("read guest manifest")?;

        serde_json::from_slice(&bytes).context("decode guest manifest")
    }

    /// Checks executable digests and machine types before a test or packager uses them.
    /// This does not execute artifacts or establish trust in a downloaded bundle.
    pub fn verify(&self, directory: &Path, architecture: &str) -> Result<()> {
        ensure!(
            self.architecture == architecture,
            "guest architecture mismatch"
        );
        ensure!(
            self.protocol == mantissa_guest::PROTOCOL,
            "unsupported guest protocol"
        );
        ensure!(
            self.build.len() == 64 && self.build.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid guest build identity"
        );

        for (name, expected) in [
            ("mantissa-guest-init", &self.supervisor_sha256),
            ("mantissa-sandbox-init", &self.sandbox_sha256),
        ] {
            let path = directory.join(name);
            let bytes = fs::read(&path).with_context(|| format!("read guest executable {name}"))?;
            verify_static_elf(&bytes, architecture)?;
            ensure!(
                format!("{:x}", Sha256::digest(&bytes)) == *expected,
                "guest executable digest mismatch: {name}"
            );
        }

        Ok(())
    }
}

/// Reads the single checked-in definition used by guest builds and kernel fixtures.
pub fn release() -> Result<Release> {
    serde_json::from_str(include_str!("../../../guest/release.json"))
        .context("decode guest release definition")
}

/// Rejects dynamic executables and wrong machines before they enter a guest artifact.
/// Firecracker's init filesystem has no host dynamic loader or shared libraries.
pub fn verify_static_elf(bytes: &[u8], architecture: &str) -> Result<()> {
    let machine: u16 = match architecture {
        "aarch64" => 183,
        "x86_64" => 62,
        _ => anyhow::bail!("unsupported guest architecture: {architecture}"),
    };
    ensure!(
        bytes.len() >= 64 && &bytes[..6] == b"\x7fELF\x02\x01",
        "guest executable must be little-endian ELF64"
    );
    ensure!(
        u16::from_le_bytes(bytes[18..20].try_into()?) == machine,
        "guest executable architecture mismatch"
    );

    // ELF64 records the program-header table's offset, entry size, and count here.
    // Bounds checks below reject malformed tables before any slice is accessed.
    let offset = usize::try_from(u64::from_le_bytes(bytes[32..40].try_into()?))?;
    let size = usize::from(u16::from_le_bytes(bytes[54..56].try_into()?));
    let count = usize::from(u16::from_le_bytes(bytes[56..58].try_into()?));
    ensure!(
        size >= 56 && count > 0,
        "guest executable has no valid program headers"
    );

    for index in 0..count {
        let start = offset
            .checked_add(index.checked_mul(size).context("ELF header overflow")?)
            .context("ELF header overflow")?;
        let end = start.checked_add(size).context("ELF header overflow")?;
        let header = bytes
            .get(start..end)
            .context("truncated guest ELF program header")?;
        let kind = u32::from_le_bytes(header[..4].try_into()?);
        ensure!(kind != 3, "guest executable must have no interpreter");

        // Static PIE executables can carry relocation tables without loading libraries.
        // Reject DT_NEEDED rather than rejecting their entire dynamic section.
        if kind == 2 {
            let start = usize::try_from(u64::from_le_bytes(header[8..16].try_into()?))?;
            let length = usize::try_from(u64::from_le_bytes(header[32..40].try_into()?))?;
            let end = start
                .checked_add(length)
                .context("ELF dynamic section overflow")?;
            let entries = bytes
                .get(start..end)
                .context("truncated ELF dynamic section")?;
            ensure!(length.is_multiple_of(16), "invalid ELF dynamic section");

            for entry in entries.as_chunks::<16>().0 {
                let tag = u64::from_le_bytes(entry[..8].try_into()?);
                if tag == 0 {
                    break;
                }
                ensure!(
                    tag != 1,
                    "guest executable must have no dynamic dependencies"
                );
            }
        }
    }

    Ok(())
}

/// Hashes artifact bytes with bounded memory when checking executables and kernel archives.
pub fn sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut bytes = [0; 64 * 1024];
    loop {
        let count = file.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }

    Ok(format!("{:x}", digest.finalize()))
}

/// Rejects unexpected tool versions before they can change release artifact contents.
pub fn check_tool(command: &mut Command, expected: &str) -> Result<()> {
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "guest build tool failed: {command:?}"
    );
    let version = String::from_utf8(output.stdout)?;
    ensure!(
        version
            .lines()
            .next()
            .is_some_and(|line| line.split_whitespace().any(|part| part == expected)),
        "unexpected guest build tool version: expected {expected}, got {version}"
    );

    Ok(())
}
