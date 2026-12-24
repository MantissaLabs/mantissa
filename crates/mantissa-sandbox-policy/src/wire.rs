use mantissa_protocol::{read_path, workload as wire};

use super::{
    RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathKind,
    RuntimeSandboxPathRule, RuntimeSandboxPolicy,
};

/// Writes typed policy grants without passing helper-specific environment encodings through RPC.
pub fn write_policy(policy: &RuntimeSandboxPolicy, mut builder: wire::sandbox_policy::Builder<'_>) {
    if let Some(directory) = &policy.working_directory {
        builder.set_directory(directory.as_os_str().as_encoded_bytes());
    }
    builder.set_has_directory(policy.working_directory.is_some());
    builder.set_block_network(policy.network == RuntimeSandboxNetworkMode::Blocked);

    let mut paths = builder.init_paths(policy.filesystem.len() as u32);
    for (index, rule) in policy.filesystem.iter().enumerate() {
        let mut target = paths.reborrow().get(index as u32);
        target.set_path(rule.path.as_os_str().as_encoded_bytes());
        target.set_file(rule.kind == RuntimeSandboxPathKind::File);
        target.set_optional(rule.optional);
        target.set_access(match rule.access {
            RuntimeSandboxAccessMode::Read => wire::SandboxAccess::Read,
            RuntimeSandboxAccessMode::Write => wire::SandboxAccess::Write,
            RuntimeSandboxAccessMode::ReadWrite => wire::SandboxAccess::ReadWrite,
        });
    }
}

/// Restores a policy with file grants kept distinct from directory grants.
pub fn read_policy(
    reader: wire::sandbox_policy::Reader<'_>,
) -> capnp::Result<RuntimeSandboxPolicy> {
    let directory = read_path(reader.get_directory()?)?;
    let mut filesystem = Vec::new();
    for rule in reader.get_paths()? {
        filesystem.push(RuntimeSandboxPathRule {
            path: read_path(rule.get_path()?)?,
            optional: rule.get_optional(),
            kind: if rule.get_file() {
                RuntimeSandboxPathKind::File
            } else {
                RuntimeSandboxPathKind::Directory
            },
            access: match rule.get_access()? {
                wire::SandboxAccess::Read => RuntimeSandboxAccessMode::Read,
                wire::SandboxAccess::Write => RuntimeSandboxAccessMode::Write,
                wire::SandboxAccess::ReadWrite => RuntimeSandboxAccessMode::ReadWrite,
            },
        });
    }

    Ok(RuntimeSandboxPolicy {
        working_directory: reader.get_has_directory().then_some(directory),
        filesystem,
        network: if reader.get_block_network() {
            RuntimeSandboxNetworkMode::Blocked
        } else {
            RuntimeSandboxNetworkMode::AllowAll
        },
    })
}
