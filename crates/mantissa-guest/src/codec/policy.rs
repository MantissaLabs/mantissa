use anyhow::{Context, Result, ensure};
use mantissa_protocol::guest as wire;

/// Preserves explicit path grants on the wire instead of granting permissions through
/// environment values.
pub(super) fn put(
    mut out: wire::sandbox_policy::Builder<'_>,
    policy: &mantissa_sandbox_policy::RuntimeSandboxPolicy,
) -> Result<()> {
    use mantissa_sandbox_policy::{
        RuntimeSandboxAccessMode as Access, RuntimeSandboxNetworkMode, RuntimeSandboxPathKind,
    };

    if let Some(directory) = &policy.working_directory {
        out.set_working_directory(
            directory
                .to_str()
                .context("guest sandbox directory encoding")?,
        );
    }
    out.set_block_network(policy.network == RuntimeSandboxNetworkMode::Blocked);

    let mut paths = out.init_paths(policy.filesystem.len() as u32);

    for (index, path) in policy.filesystem.iter().enumerate() {
        let mut entry = paths.reborrow().get(index as u32);
        entry.set_path(path.path.to_str().context("guest sandbox path encoding")?);
        entry.set_file(path.kind == RuntimeSandboxPathKind::File);
        entry.set_optional(path.optional);
        entry.set_access(match path.access {
            Access::Read => wire::SandboxAccess::Read,
            Access::Write => wire::SandboxAccess::Write,
            Access::ReadWrite => wire::SandboxAccess::ReadWrite,
        });
    }

    Ok(())
}

/// Decodes one bounded policy into the same typed grants consumed by the host and sandbox
/// helper.
pub(super) fn read(
    value: wire::sandbox_policy::Reader<'_>,
) -> Result<mantissa_sandbox_policy::RuntimeSandboxPolicy> {
    use mantissa_sandbox_policy::{
        RuntimeSandboxAccessMode as Access, RuntimeSandboxNetworkMode, RuntimeSandboxPathKind,
        RuntimeSandboxPathRule, RuntimeSandboxPolicy,
    };

    let directory = value.get_working_directory()?.to_str()?;
    let paths = value.get_paths()?;
    ensure!(paths.len() <= 256, "guest sandbox rule count limit");
    let mut filesystem = Vec::new();

    for path in paths {
        filesystem.push(RuntimeSandboxPathRule {
            path: path.get_path()?.to_str()?.into(),
            optional: path.get_optional(),
            kind: if path.get_file() {
                RuntimeSandboxPathKind::File
            } else {
                RuntimeSandboxPathKind::Directory
            },
            access: match path.get_access()? {
                wire::SandboxAccess::Read => Access::Read,
                wire::SandboxAccess::Write => Access::Write,
                wire::SandboxAccess::ReadWrite => Access::ReadWrite,
            },
        });
    }

    Ok(RuntimeSandboxPolicy {
        working_directory: (!directory.is_empty()).then(|| directory.into()),
        filesystem,
        network: if value.get_block_network() {
            RuntimeSandboxNetworkMode::Blocked
        } else {
            RuntimeSandboxNetworkMode::AllowAll
        },
    })
}
