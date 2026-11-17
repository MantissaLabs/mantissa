//! Explicit local guest artifact preparation shared by development commands and boot
//! tests. Host builds never call this crate's build commands.

use std::process::Command;

use anyhow::{Result, ensure};

pub mod bundle;
pub mod kernel;
#[cfg(feature = "registry")]
pub mod registry;

pub use mantissa_guest::artifact::{release, sha256, verify_static_elf};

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
