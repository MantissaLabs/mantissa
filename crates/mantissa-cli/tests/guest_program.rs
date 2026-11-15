#![cfg(target_os = "linux")]

use anyhow::{Result, ensure};
use mantissa::runtime::guest::PROGRAM;
use sha2::{Digest, Sha256};

/// Checks that the installed binary carries the raw guest executable. A library
/// test alone would not catch the linker discarding it from the CLI binary.
#[test]
fn mantissa_executable_contains_the_guest_program() -> Result<()> {
    let executable = std::fs::read(env!("CARGO_BIN_EXE_mantissa"))?;

    ensure!(
        PROGRAM.bytes.starts_with(b"\x7fELF"),
        "guest program is not an ELF executable"
    );
    ensure!(
        format!("{:x}", Sha256::digest(PROGRAM.bytes)) == PROGRAM.sha256,
        "guest program digest does not match its embedded bytes"
    );
    ensure!(
        memchr::memmem::find(&executable, PROGRAM.bytes).is_some(),
        "Mantissa executable is missing the guest program"
    );

    Ok(())
}
