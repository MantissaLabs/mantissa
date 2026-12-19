use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use cpio::{NewcBuilder, NewcReader};
use sha2::{Digest, Sha256};

use super::{MAX_PROGRAM_BYTES, Programs, verify_static_elf};

const DIRECTORIES: &[&str] = &["dev", "proc", "sys", "run", "tmp", "workload"];

/// Packages the control programs and, for GPU guests, the signed compute driver.
pub fn initramfs(programs: &Programs, directory: &Path, driver: Option<&Path>) -> Result<Vec<u8>> {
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

    if let Some(root) = driver {
        for name in driver_directories(crate::nvidia::VERSION) {
            entries.push((
                NewcBuilder::new(&name).mode(0o040755).nlink(2),
                Cursor::new(Vec::new()),
            ));
        }
        for name in crate::nvidia::files(crate::nvidia::VERSION) {
            entries.push((
                NewcBuilder::new(&name).mode(0o100555),
                Cursor::new(std::fs::read(root.join(name))?),
            ));
        }
    }

    let bytes = cpio::write_cpio(entries.into_iter(), Vec::new())?;
    verify_archive(
        Cursor::new(&bytes),
        programs,
        driver.map(|_| crate::nvidia::VERSION),
    )?;

    Ok(bytes)
}

/// Checks control program identities and rejects extra archive entries, including
/// application files or credentials.
pub fn verify_initramfs(bytes: &[u8], programs: &Programs) -> Result<()> {
    ensure!(
        bytes.len() as u64 <= super::MAX_STANDARD_INITRAMFS_BYTES,
        "boot initramfs byte limit"
    );

    verify_archive(Cursor::new(bytes), programs, None)
}

/// Creates the firmware search path before Linux unpacks the GSP firmware files.
fn driver_directories(version: &str) -> [String; 6] {
    [
        "nvidia".into(),
        "nvidia/lib".into(),
        "lib".into(),
        "lib/firmware".into(),
        "lib/firmware/nvidia".into(),
        format!("lib/firmware/nvidia/{version}"),
    ]
}

/// Checks the signed file list without holding the entire driver in host memory.
pub(super) fn verify_archive(
    mut input: impl Read,
    programs: &Programs,
    driver: Option<&str>,
) -> Result<()> {
    programs.validate(&programs.architecture)?;
    let directories = driver.map(driver_directories);
    let files = driver.map(crate::nvidia::files).unwrap_or_default();
    let expected_entries =
        DIRECTORIES.len() + 3 + directories.as_ref().map_or(0, |dirs| dirs.len()) + files.len();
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
            names.insert(name.clone()) && names.len() <= expected_entries,
            "duplicate or extra boot initramfs entry"
        );
        ensure!(
            entry.uid() == 0 && entry.gid() == 0,
            "boot control files must be owned by root"
        );

        if DIRECTORIES.contains(&name.as_str())
            || directories
                .as_ref()
                .is_some_and(|dirs| dirs.contains(&name))
        {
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
        } else if files.contains(&name) {
            ensure!(
                entry.mode() == 0o100555 && entry.nlink() == 1 && entry.file_size() > 0,
                "invalid NVIDIA driver file {name}"
            );
            let size = u64::from(entry.file_size());

            const SIGNATURE: &[u8] = b"~Module signature appended~\n";
            let module = name.ends_with(".ko");
            let data_size = if module {
                size.checked_sub(SIGNATURE.len() as u64)
                    .context("truncated NVIDIA module")?
            } else {
                size
            };
            let copied = std::io::copy(&mut reader.by_ref().take(data_size), &mut std::io::sink())?;
            ensure!(copied == data_size, "truncated NVIDIA driver file {name}");

            if module {
                let mut trailer = [0; SIGNATURE.len()];
                reader.read_exact(&mut trailer)?;
                ensure!(trailer == SIGNATURE, "unsigned NVIDIA module {name}");
            }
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

    ensure!(
        names.len() == expected_entries,
        "boot initramfs is missing control files"
    );
    ensure!(
        input.read(&mut [0])? == 0,
        "boot initramfs has trailing data"
    );

    Ok(())
}
