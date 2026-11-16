/// Wraps the explicitly built supervisor in a minimal filesystem for the boot test.
pub(super) fn bytes(init: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for directory in ["dev", "proc", "sys", "run", "tmp", "workload"] {
        cpio_entry(&mut bytes, directory, 0o040755, &[], 0, 0);
    }

    cpio_entry(&mut bytes, "dev/console", 0o020600, &[], 5, 1);
    cpio_entry(&mut bytes, "init", 0o100755, init, 0, 0);
    cpio_entry(&mut bytes, "TRAILER!!!", 0, &[], 0, 0);

    bytes
}

/// Writes a newc archive entry with the name and data alignment required by Linux.
fn cpio_entry(out: &mut Vec<u8>, name: &str, mode: u32, bytes: &[u8], major: u32, minor: u32) {
    // The fixed newc header uses root ownership, one link, and zero timestamps
    // and checksums. The filename size includes its terminating NUL byte.
    let header = format!(
        "070701{:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{major:08x}{minor:08x}{:08x}{:08x}",
        0,
        0,
        0,
        1,
        0,
        bytes.len(),
        0,
        0,
        name.len() + 1,
        0
    );

    out.extend(header.as_bytes());
    out.extend(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }

    out.extend(bytes);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}
