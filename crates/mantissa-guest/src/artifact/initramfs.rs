use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use cpio::{NewcBuilder, NewcReader};
use sha2::{Digest, Sha256};

use super::{MAX_INITRAMFS_BYTES, MAX_PROGRAM_BYTES, Programs, verify_static_elf};

const DIRECTORIES: &[&str] = &["dev", "proc", "sys", "run", "tmp", "workload"];

/// Packages only verified control programs and the minimal directories needed before
/// guest configuration.
pub fn initramfs(programs: &Programs, directory: &Path) -> Result<Vec<u8>> {
    programs.verify(directory, &programs.architecture)?;
    let mut entries: Vec<_> = DIRECTORIES
        .iter()
        .map(|name| {
            (
                NewcBuilder::new(name).mode(0o040755).nlink(2),
                Cursor::new(Vec::new()),
            )
        })
        .collect();
    entries.push((
        NewcBuilder::new("dev/console")
            .mode(0o020600)
            .rdev_major(5)
            .rdev_minor(1),
        Cursor::new(Vec::new()),
    ));

    for (source, target) in [
        ("mantissa-guest-init", "init"),
        ("mantissa-sandbox-init", "mantissa-sandbox-init"),
    ] {
        entries.push((
            NewcBuilder::new(target).mode(0o100555),
            Cursor::new(std::fs::read(directory.join(source))?),
        ));
    }

    let bytes = cpio::write_cpio(entries.into_iter(), Vec::new())?;
    verify_initramfs(&bytes, programs)?;

    Ok(bytes)
}

/// Checks control program identities and rejects extra archive entries, including
/// application files or credentials.
pub fn verify_initramfs(bytes: &[u8], programs: &Programs) -> Result<()> {
    programs.validate(&programs.architecture)?;
    ensure!(
        bytes.len() as u64 <= MAX_INITRAMFS_BYTES,
        "boot initramfs byte limit"
    );
    let mut input = Cursor::new(bytes);
    let mut names = HashSet::new();

    loop {
        let mut reader = NewcReader::new(input).context("read boot initramfs entry")?;
        let entry = reader.entry();
        if entry.is_trailer() {
            ensure!(
                entry.file_size() == 0,
                "boot initramfs trailer has contents"
            );
            input = reader.finish()?;
            break;
        }

        let name = entry.name().to_string();
        ensure!(
            names.insert(name.clone()) && names.len() <= 9,
            "duplicate or extra boot initramfs entry"
        );
        ensure!(
            entry.uid() == 0 && entry.gid() == 0,
            "boot control files must be owned by root"
        );

        if DIRECTORIES.contains(&name.as_str()) {
            ensure!(
                entry.mode() == 0o040755 && entry.file_size() == 0,
                "invalid boot directory"
            );
        } else if name == "dev/console" {
            ensure!(
                entry.mode() == 0o020600
                    && entry.file_size() == 0
                    && entry.rdev_major() == 5
                    && entry.rdev_minor() == 1,
                "invalid boot console device"
            );
        } else {
            let expected = match name.as_str() {
                "init" => &programs.supervisor_sha256,
                "mantissa-sandbox-init" => &programs.sandbox_sha256,
                _ => anyhow::bail!("unexpected boot initramfs entry"),
            };
            ensure!(
                entry.mode() == 0o100555
                    && entry.nlink() == 1
                    && u64::from(entry.file_size()) <= MAX_PROGRAM_BYTES,
                "invalid boot executable metadata"
            );
            let declared = entry.file_size() as usize;
            let mut executable = Vec::new();
            reader.read_to_end(&mut executable)?;
            ensure!(executable.len() == declared, "truncated boot executable");
            ensure!(
                format!("{:x}", Sha256::digest(&executable)) == *expected,
                "boot executable digest mismatch"
            );
            verify_static_elf(&executable, &programs.architecture)?;
        }

        input = reader.finish()?;
    }

    ensure!(names.len() == 9, "boot initramfs is missing control files");
    ensure!(
        input.position() == bytes.len() as u64,
        "boot initramfs has trailing data"
    );

    Ok(())
}
