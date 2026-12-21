//! Runtime permissions shared by launches and later exec commands inside the container.

use std::path::Path;

use nono::{AccessMode, CapabilitySet, FsCapability, NonoError};

use crate::SandboxInitError;

/// Limits automatic directory access to programs, libraries, certificates, and time zones.
const READ_DIRECTORIES: &[&str] = &[
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/local/bin",
    "/usr/local/lib",
    "/usr/local/lib64",
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/extracted",
    "/usr/share/zoneinfo",
];

/// These files provide library configuration, name resolution, time, and random data.
const READ_FILES: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    // OpenSSL clients such as Node read this configuration during startup.
    "/etc/ssl/openssl.cnf",
    "/dev/urandom",
    "/dev/random",
    "/dev/zero",
];

/// Grant the executable and its runtime dependencies without exposing
/// neighboring files in the application directory.
pub(super) fn runtime_capabilities(executable: &Path) -> Result<CapabilitySet, SandboxInitError> {
    let mut capabilities = CapabilitySet::new();
    for path in READ_DIRECTORIES {
        add_optional(
            &mut capabilities,
            FsCapability::new_dir(path, AccessMode::Read),
        )?;
    }

    for path in READ_FILES {
        add_optional(
            &mut capabilities,
            FsCapability::new_file(path, AccessMode::Read),
        )?;
    }

    // Output redirection needs a writable null device.
    add_optional(
        &mut capabilities,
        FsCapability::new_file("/dev/null", AccessMode::ReadWrite),
    )?;

    Ok(capabilities.allow_file(executable, AccessMode::Read)?)
}

/// Skip runtime files absent from the image and preserve permission and type errors.
fn add_optional(
    capabilities: &mut CapabilitySet,
    grant: nono::Result<FsCapability>,
) -> Result<(), SandboxInitError> {
    match grant {
        Ok(grant) => capabilities.add_fs(grant),
        Err(NonoError::PathNotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }

    Ok(())
}

/// Recognize CUDA toolkit directories without matching unrelated image data
/// such as `cuda-models`.
#[cfg(target_os = "linux")]
fn is_cuda_toolkit(name: &str) -> bool {
    if name == "cuda" {
        return true;
    }

    let Some((major, minor)) = name
        .strip_prefix("cuda-")
        .and_then(|version| version.split_once('.'))
    else {
        return false;
    };

    [major, minor]
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Let GPU commands load the image's CUDA libraries, including installations
/// where `lib64` links to the native architecture's library directory.
#[cfg(target_os = "linux")]
pub(super) fn allow_cuda_libraries(capabilities: &mut CapabilitySet, prefix: &Path) {
    let Ok(entries) = std::fs::read_dir(prefix) else {
        return;
    };

    for entry in entries.flatten() {
        if !entry.file_name().to_str().is_some_and(is_cuda_toolkit) {
            continue;
        }

        let toolkit = entry.path();
        for directory in [
            "lib",
            "lib64",
            "targets/x86_64-linux/lib",
            "targets/sbsa-linux/lib",
            "targets/aarch64-linux/lib",
        ] {
            // Grant only real directories at known locations. A toolkit link
            // works when its destination is itself an allowed library directory.
            if let Ok(grant) = FsCapability::new_dir(toolkit.join(directory), AccessMode::Read)
                && grant.resolved == grant.original
            {
                capabilities.add_fs(grant);
            }
        }
    }
}

/// CUDA aliases may point at supported library directories, but must never
/// expose sibling files or private data through a redirected library path.
#[cfg(all(test, target_os = "linux"))]
#[test]
fn cuda_library_grants_stay_inside_toolkit_library_directories() -> std::io::Result<()> {
    use std::fs;
    use std::os::unix::fs::symlink;

    let image = tempfile::tempdir()?;
    let prefix = image.path().canonicalize()?;
    let toolkit = prefix.join("cuda-12.8");
    let libraries = toolkit.join("targets/sbsa-linux/lib");
    fs::create_dir_all(&libraries)?;
    symlink("cuda-12.8", prefix.join("cuda"))?;
    symlink("targets/sbsa-linux/lib", toolkit.join("lib64"))?;

    let private = prefix.join("private");
    fs::create_dir(&private)?;
    symlink(&private, toolkit.join("lib"))?;
    fs::create_dir_all(prefix.join("cuda-models/lib64"))?;

    let mut capabilities = CapabilitySet::new();
    allow_cuda_libraries(&mut capabilities, &prefix);

    let grants = capabilities.fs_capabilities();
    assert_eq!(grants.len(), 1, "unexpected library grants: {grants:?}");
    assert_eq!(grants[0].resolved, libraries);
    assert_eq!(grants[0].access, AccessMode::Read);
    Ok(())
}
