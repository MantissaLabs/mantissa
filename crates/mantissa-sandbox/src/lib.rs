use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use mantissa_sandbox_policy::NvidiaComputeDevices;
use mantissa_sandbox_policy::{
    MANTISSA_SANDBOX_CHECK_ARGUMENT, MANTISSA_SANDBOX_POLICY_ENV_VAR, RuntimeSandboxAccessMode,
    RuntimeSandboxNetworkMode, RuntimeSandboxPathKind, RuntimeSandboxPathRule,
    RuntimeSandboxPolicy, RuntimeSandboxPolicyCodecError,
};
#[cfg(target_os = "linux")]
use nono::sandbox::{SeccompNetFallback, SeccompOpts};
use nono::{AccessMode, CapabilitySet, FsCapability, NonoError, Sandbox};
use thiserror::Error;

mod bootstrap;
#[cfg(target_os = "linux")]
mod session;

/// Errors returned while the sandbox helper translates one Mantissa policy into active isolation.
#[derive(Debug, Error)]
pub enum SandboxInitError {
    #[error("sandbox policy environment variable {env_var} is missing")]
    MissingPolicyEnv { env_var: &'static str },

    #[error("sandbox policy environment variable {env_var} is not valid unicode")]
    InvalidPolicyEnv { env_var: &'static str },

    #[error("sandbox policy transport is invalid: {0}")]
    PolicyCodec(#[from] RuntimeSandboxPolicyCodecError),

    #[error("sandboxed command must contain at least one argument")]
    MissingCommand,

    #[error("sandbox command was not found or is not executable: {0}")]
    CommandNotExecutable(String),

    #[error("sandbox working directory must resolve to a directory: {0}")]
    WorkingDirectoryNotDirectory(String),

    #[error("sandbox working directory is not readable under the declared policy: {0}")]
    WorkingDirectoryNotAllowed(String),

    #[error("optional sandbox path resolves to another location: {0}")]
    RedirectedPath(PathBuf),

    #[cfg(target_os = "linux")]
    #[error("sandbox cannot use NVIDIA device {path}: {source}")]
    GpuDevice {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("sandbox initialization failed: {0}")]
    Sandbox(#[from] NonoError),

    #[error("sandbox helper io failed: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(target_os = "linux")]
    #[error("proxy-only network fallback is not supported by the mantissa sandbox helper")]
    UnsupportedProxyFallback,

    #[cfg(target_os = "linux")]
    #[error(
        "sandbox requires Landlock ABI V3 or newer to protect read-only files from truncation, detected {0}"
    )]
    UnsupportedLandlockVersion(&'static str),
}

/// Restricts the workload before exec, or checks the same restrictions without running it.
///
/// Docker uses `--check` with the workload command to verify its image and policy
/// in a disposable container before creating the actual workload container.
pub fn run_sandbox_init<I>(args: I) -> Result<(), SandboxInitError>
where
    I: IntoIterator<Item = OsString>,
{
    let policy = load_runtime_sandbox_policy_from_env()?;
    let mut args = args.into_iter().peekable();
    let check_only = args
        .next_if(|arg| {
            arg == MANTISSA_SANDBOX_CHECK_ARGUMENT || arg == mantissa_sandbox_policy::CHECK_SESSION
        })
        .is_some();
    args.next_if(|arg| arg == "--");
    let command = resolve_target_command_from_args(args)?;

    if let Some(working_directory) = policy.working_directory.as_ref() {
        // Following an image's /tmp symlink could grant writes outside the workspace.
        if working_directory == Path::new("/tmp")
            && !std::fs::symlink_metadata(working_directory)?.is_dir()
        {
            return Err(SandboxInitError::WorkingDirectoryNotDirectory(
                "/tmp".into(),
            ));
        }

        env::set_current_dir(working_directory)?;
    }

    let executable = resolve_executable(&command[0])?;
    let capabilities = build_capability_set(&policy, &executable)?;
    apply_sandbox(&capabilities)?;

    #[cfg(target_os = "linux")]
    verify_compute_devices(&capabilities, check_only)?;

    if check_only {
        return Ok(());
    }

    // Only the trusted helper has these operations. Arguments to any other
    // executable pass through unchanged, even if they look like helper flags.
    #[cfg(target_os = "linux")]
    if command[0] == mantissa_sandbox_policy::MANTISSA_SANDBOX_HELPER_PATH {
        return session::run(&command[1..]).map_err(SandboxInitError::Io);
    }

    exec_target_command(&executable, &command)
}

/// Verify Docker or the guest exposed the expected character devices. A
/// regular file or symlink at a device path must never satisfy a GPU grant.
#[cfg(target_os = "linux")]
fn verify_compute_devices(
    capabilities: &CapabilitySet,
    check_only: bool,
) -> Result<(), SandboxInitError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

    use nix::libc;

    for grant in capabilities.fs_capabilities() {
        let path = &grant.original;
        let Some(suffix) = path
            .to_str()
            .and_then(|path| path.strip_prefix("/dev/nvidia"))
        else {
            continue;
        };
        let failure = |source| SandboxInitError::GpuDevice {
            path: path.clone(),
            source,
        };
        let (major, minor) = match suffix {
            "ctl" => (195, 255),
            "-uvm" => {
                let devices = std::fs::read_to_string("/proc/devices")?;
                let major = NvidiaComputeDevices::uvm_major(&devices).ok_or_else(|| {
                    failure(std::io::Error::other(
                        "unified memory driver is unavailable",
                    ))
                })?;
                (major, 0)
            }
            number => match number.parse::<u32>() {
                Ok(minor) if minor < 255 => (195, minor),
                _ => continue,
            },
        };

        let node = std::fs::symlink_metadata(path).map_err(failure)?;
        if !node.file_type().is_char_device() || node.rdev() != libc::makedev(major, minor) {
            return Err(failure(std::io::Error::other(format!(
                "expected character device {major}:{minor}"
            ))));
        }

        // Test the image user's access under the active sandbox before Docker
        // creates the workload. Ordinary execs need only check the identity.
        if check_only {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(failure)?;
        }
    }

    Ok(())
}

/// Loads one serialized runtime sandbox policy from the helper environment.
fn load_runtime_sandbox_policy_from_env() -> Result<RuntimeSandboxPolicy, SandboxInitError> {
    let encoded = match env::var(MANTISSA_SANDBOX_POLICY_ENV_VAR) {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => {
            return Err(SandboxInitError::MissingPolicyEnv {
                env_var: MANTISSA_SANDBOX_POLICY_ENV_VAR,
            });
        }
        Err(env::VarError::NotUnicode(_)) => {
            return Err(SandboxInitError::InvalidPolicyEnv {
                env_var: MANTISSA_SANDBOX_POLICY_ENV_VAR,
            });
        }
    };

    RuntimeSandboxPolicy::decode_env_value(&encoded).map_err(SandboxInitError::from)
}

/// Resolves the workload command that the helper must `exec` after sandboxing.
fn resolve_target_command_from_args<I>(args: I) -> Result<Vec<OsString>, SandboxInitError>
where
    I: IntoIterator<Item = OsString>,
{
    let command = args.into_iter().collect::<Vec<_>>();
    if command.is_empty() {
        return Err(SandboxInitError::MissingCommand);
    }
    Ok(command)
}

/// Applies filesystem and network restrictions before starting the workload.
///
/// Linux needs the static seccomp filter even when Landlock can restrict TCP,
/// because Landlock does not block UDP. Proxy-dependent fallbacks are rejected.
fn apply_sandbox(capabilities: &CapabilitySet) -> Result<(), SandboxInitError> {
    #[cfg(target_os = "linux")]
    {
        let abi = Sandbox::detect_abi()?;
        // Read-only permissions must prevent truncation as well as ordinary writes.
        if !abi.has_truncate() {
            return Err(SandboxInitError::UnsupportedLandlockVersion(
                abi.version_string(),
            ));
        }

        match Sandbox::apply_seccomp_with_abi(capabilities, &abi, SeccompOpts::network_baseline())?
        {
            SeccompNetFallback::None | SeccompNetFallback::BlockAll => Ok(()),
            SeccompNetFallback::ProxyOnly { .. } => Err(SandboxInitError::UnsupportedProxyFallback),
        }
    }

    #[cfg(target_os = "macos")]
    {
        Sandbox::apply_auto(capabilities)?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(NonoError::UnsupportedPlatform(std::env::consts::OS.to_string()).into())
}

/// Adds declared permissions to the runtime files needed to launch the selected executable.
fn build_capability_set(
    policy: &RuntimeSandboxPolicy,
    executable: &Path,
) -> Result<CapabilitySet, SandboxInitError> {
    let mut capabilities = bootstrap::runtime_capabilities(executable)?;

    for rule in &policy.filesystem {
        let Some(grant) = resolve_path_rule(rule)? else {
            continue;
        };
        capabilities.add_fs(grant);

        // Docker and Firecracker grant the control device even for a single
        // card. Image environment variables cannot request library access.
        #[cfg(target_os = "linux")]
        if rule.kind == RuntimeSandboxPathKind::File
            && rule.access == RuntimeSandboxAccessMode::ReadWrite
            && rule.path == Path::new(NvidiaComputeDevices::CONTROL_DEVICE)
        {
            for prefix in ["/usr/local", "/opt"] {
                bootstrap::allow_cuda_libraries(&mut capabilities, Path::new(prefix));
            }
        }
    }

    capabilities = match policy.network {
        RuntimeSandboxNetworkMode::AllowAll => capabilities,
        RuntimeSandboxNetworkMode::Blocked => capabilities.block_network(),
    };

    validate_working_directory(policy, &capabilities)?;
    Ok(capabilities)
}

/// Resolve grants inside the workload. Only a missing optional path can be skipped.
fn resolve_path_rule(
    rule: &RuntimeSandboxPathRule,
) -> Result<Option<FsCapability>, SandboxInitError> {
    let access = access_mode(rule.access);
    let grant = match rule.kind {
        RuntimeSandboxPathKind::Directory => FsCapability::new_dir(&rule.path, access),
        RuntimeSandboxPathKind::File => FsCapability::new_file(&rule.path, access),
    };

    match grant {
        Err(NonoError::PathNotFound(_)) if rule.optional => Ok(None),

        // An image must not redirect an automatic grant such as /tmp to a wider tree.
        Ok(grant) if rule.optional && grant.resolved != grant.original => {
            Err(SandboxInitError::RedirectedPath(grant.original))
        }
        Ok(grant) => Ok(Some(grant)),
        Err(error) => Err(error.into()),
    }
}

/// Resolves PATH before restricting access so exec uses the same file that received permission.
fn resolve_executable(command: &std::ffi::OsStr) -> Result<PathBuf, SandboxInitError> {
    let path = Path::new(command);
    let candidates = if path.components().count() > 1 || path.is_absolute() {
        vec![path.to_path_buf()]
    } else {
        env::split_paths(&env::var_os("PATH").unwrap_or_else(|| "/bin:/usr/bin".into()))
            .map(|directory| directory.join(path))
            .collect()
    };

    for candidate in candidates {
        let Ok(metadata) = candidate.metadata() else {
            continue;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }

        if metadata.is_file() {
            return Ok(if candidate.is_absolute() {
                candidate
            } else {
                env::current_dir()?.join(candidate)
            });
        }
    }

    Err(SandboxInitError::CommandNotExecutable(
        command.to_string_lossy().into_owned(),
    ))
}
/// Maps one Mantissa sandbox access mode into the current helper backend model.
fn access_mode(mode: RuntimeSandboxAccessMode) -> AccessMode {
    match mode {
        RuntimeSandboxAccessMode::Read => AccessMode::Read,
        RuntimeSandboxAccessMode::Write => AccessMode::Write,
        RuntimeSandboxAccessMode::ReadWrite => AccessMode::ReadWrite,
    }
}

/// Verifies that the declared working directory remains readable after the sandbox applies.
fn validate_working_directory(
    policy: &RuntimeSandboxPolicy,
    capabilities: &CapabilitySet,
) -> Result<(), SandboxInitError> {
    let Some(working_directory) = policy.working_directory.as_ref() else {
        return Ok(());
    };

    let resolved = working_directory.canonicalize()?;
    if !resolved.is_dir() {
        return Err(SandboxInitError::WorkingDirectoryNotDirectory(
            resolved.display().to_string(),
        ));
    }

    if capabilities.path_covered_with_access(Path::new(&resolved), AccessMode::Read) {
        return Ok(());
    }

    Err(SandboxInitError::WorkingDirectoryNotAllowed(
        resolved.display().to_string(),
    ))
}

/// Replaces the helper process with the real workload command after sandboxing.
fn exec_target_command(executable: &Path, command: &[OsString]) -> Result<(), SandboxInitError> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        let mut process = std::process::Command::new(executable);
        // Preserve names used by programs such as BusyBox to select their behavior.
        process.arg0(&command[0]);
        process.args(&command[1..]);
        process.env_remove(MANTISSA_SANDBOX_POLICY_ENV_VAR);
        Err(SandboxInitError::Io(process.exec()))
    }

    #[cfg(not(unix))]
    {
        let status = std::process::Command::new(executable)
            .args(&command[1..])
            .env_remove(MANTISSA_SANDBOX_POLICY_ENV_VAR)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(SandboxInitError::Io(std::io::Error::other(format!(
                "sandboxed command exited with status {status}"
            ))))
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn resolve_target_command_from_args_rejects_empty_input() {
        let error = resolve_target_command_from_args(Vec::<OsString>::new())
            .expect_err("helper should reject empty commands");
        assert!(matches!(error, SandboxInitError::MissingCommand));
    }

    /// Missing files and directories must fail startup unless their own rule is optional.
    #[test]
    fn only_optional_grants_skip_missing_paths() -> Result<(), SandboxInitError> {
        let image = tempdir()?;
        let missing = image.path().join("missing");

        for rule in [
            RuntimeSandboxPathRule::file(&missing, RuntimeSandboxAccessMode::Read),
            RuntimeSandboxPathRule::directory(&missing, RuntimeSandboxAccessMode::ReadWrite),
        ] {
            assert!(matches!(
                resolve_path_rule(&rule),
                Err(SandboxInitError::Sandbox(NonoError::PathNotFound(path))) if path == missing
            ));
            assert!(resolve_path_rule(&rule.optional())?.is_none());
            assert!(!missing.exists());
        }

        Ok(())
    }

    /// A file grant must never expand to a directory, even when the path is optional.
    #[test]
    fn optional_grants_reject_the_wrong_path_kind() -> Result<(), SandboxInitError> {
        let image = tempdir()?;
        let file = image.path().join("file");
        std::fs::write(&file, b"")?;

        let directory = RuntimeSandboxPathRule::directory(&file, RuntimeSandboxAccessMode::Read);
        let file = RuntimeSandboxPathRule::file(image.path(), RuntimeSandboxAccessMode::Read);

        assert!(matches!(
            resolve_path_rule(&directory.optional()),
            Err(SandboxInitError::Sandbox(NonoError::ExpectedDirectory(_)))
        ));
        assert!(matches!(
            resolve_path_rule(&file.optional()),
            Err(SandboxInitError::Sandbox(NonoError::ExpectedFile(_)))
        ));
        Ok(())
    }

    /// Image symlinks must not redirect an automatic write grant to a wider tree.
    #[cfg(unix)]
    #[test]
    fn optional_grants_reject_redirected_paths() -> Result<(), SandboxInitError> {
        let image = tempdir()?;
        let root = image.path().canonicalize()?;
        let alias = root.join("tmp");
        std::os::unix::fs::symlink(&root, &alias)?;
        let rule = RuntimeSandboxPathRule::directory(&alias, RuntimeSandboxAccessMode::ReadWrite);

        assert!(matches!(
            resolve_path_rule(&rule.optional()),
            Err(SandboxInitError::RedirectedPath(path)) if path == alias
        ));
        Ok(())
    }

    /// The helper accepts a working directory covered by an explicit grant.
    #[test]
    fn build_capability_set_accepts_readable_working_directory() {
        let temp_dir = tempdir().expect("create temp dir");
        let workspace = temp_dir.path().join("workspace");
        std::fs::create_dir(&workspace).expect("create workspace");

        let policy = RuntimeSandboxPolicy {
            working_directory: Some(workspace.clone()),
            filesystem: vec![RuntimeSandboxPathRule::directory(
                workspace,
                RuntimeSandboxAccessMode::ReadWrite,
            )],
            network: RuntimeSandboxNetworkMode::Blocked,
        };

        build_capability_set(&policy, &env::current_exe().expect("test executable"))
            .expect("working directory should be covered");
    }

    /// The helper rejects a working directory outside the allowed paths.
    #[test]
    fn build_capability_set_rejects_working_directory_outside_policy() {
        let temp_dir = tempdir().expect("create temp dir");
        let workspace = temp_dir.path().join("workspace");
        std::fs::create_dir(&workspace).expect("create workspace");
        let denied = temp_dir.path().join("denied");
        std::fs::create_dir(&denied).expect("create denied dir");

        let policy = RuntimeSandboxPolicy {
            working_directory: Some(denied.clone()),
            filesystem: vec![RuntimeSandboxPathRule::directory(
                workspace,
                RuntimeSandboxAccessMode::ReadWrite,
            )],
            network: RuntimeSandboxNetworkMode::Blocked,
        };

        let error = build_capability_set(&policy, &env::current_exe().expect("test executable"))
            .expect_err("helper should reject denied workdir");
        assert!(matches!(
            error,
            SandboxInitError::WorkingDirectoryNotAllowed(path)
            if path == denied.display().to_string()
        ));
    }
}
