use mantissa_protocol::workload as wire;
use mantissa_sandbox_policy::wire::{read_policy, write_policy};

use crate::runtime::resources::RuntimeReservation;
use crate::runtime::types::{RuntimeSandboxPolicy, RuntimeSupportContract};
use crate::workload::model::{ExecutionPlatform, IsolationMode};

use super::{ExecutionAssignment, ResolvedExecution, SelectedExecutionPlatform};

/// Rejects an unknown wire selector before it can choose a different runtime.
pub(crate) fn read_execution_platform(
    value: capnp::text::Reader<'_>,
) -> capnp::Result<ExecutionPlatform> {
    let value = value.to_str()?;
    value.parse().map_err(|()| {
        capnp::Error::failed(format!(
            "invalid execution platform '{value}', expected 'oci' or 'microvm'"
        ))
    })
}

/// Rejects an unknown wire selector before it can change the requested isolation.
pub(crate) fn read_isolation_mode(value: capnp::text::Reader<'_>) -> capnp::Result<IsolationMode> {
    let value = value.to_str()?;
    value.parse().map_err(|()| {
        capnp::Error::failed(format!(
            "invalid isolation mode '{value}', expected 'standard' or 'sandboxed'"
        ))
    })
}

/// Decoded execution choices kept separate from local runtime ownership.
#[derive(Default)]
pub(crate) struct ExecutionMetadata {
    pub resolved_execution: Option<ResolvedExecution>,
    pub sandbox_policy: Option<RuntimeSandboxPolicy>,
    pub execution_assignment: Option<ExecutionAssignment>,
}

/// Persists controller artifact choices and optional assignment state through one shared codec.
pub(crate) fn write_metadata(
    resolved: Option<&ResolvedExecution>,
    policy: Option<&RuntimeSandboxPolicy>,
    assignment: Option<&ExecutionAssignment>,
    mut builder: wire::execution_metadata::Builder<'_>,
) {
    if let Some(resolved) = resolved {
        let mut target = builder.reborrow().init_resolved();
        target.set_source_reference(&resolved.source_reference);
        target.set_image_digest(&resolved.image_digest);
        target.set_boot_bundle_reference(
            resolved
                .boot_bundle_reference
                .as_deref()
                .unwrap_or_default(),
        );
        target.set_preparation_format(resolved.preparation_format);

        let mut platforms = target
            .reborrow()
            .init_image_platforms(resolved.image_platforms.len() as u32);

        for (index, platform) in resolved.image_platforms.iter().enumerate() {
            let mut target = platforms.reborrow().get(index as u32);
            target.set_architecture(&platform.architecture);
            target.set_manifest_digest(&platform.manifest_digest);
            target.set_boot_manifest_digest(
                platform.boot_manifest_digest.as_deref().unwrap_or_default(),
            );
        }

        if let Some(policy) = &resolved.sandbox_policy {
            write_policy(policy, target.init_sandbox_policy());
        }
    }
    if let Some(policy) = policy {
        write_policy(policy, builder.reborrow().init_sandbox_policy());
    }
    if let Some(assignment) = assignment {
        write_assignment(assignment, builder.init_assignment());
    }
}

/// Decodes the three records separately so controller templates never acquire local runtime state.
pub(crate) fn read_metadata(
    reader: wire::execution_metadata::Reader<'_>,
) -> capnp::Result<ExecutionMetadata> {
    let resolved = if reader.has_resolved() {
        let value = reader.get_resolved()?;
        let boot = value.get_boot_bundle_reference()?.to_str()?;
        let platforms = value.get_image_platforms()?;
        if platforms.len() > 32 {
            return Err(capnp::Error::failed(
                "image platform count exceeds its limit".into(),
            ));
        }

        Some(ResolvedExecution {
            image_platforms: platforms
                .iter()
                .map(|platform| {
                    Ok(super::ImagePlatformManifest {
                        architecture: platform.get_architecture()?.to_str()?.into(),
                        manifest_digest: platform.get_manifest_digest()?.to_str()?.into(),
                        boot_manifest_digest: {
                            let digest = platform.get_boot_manifest_digest()?.to_str()?;
                            (!digest.is_empty()).then(|| digest.to_owned())
                        },
                    })
                })
                .collect::<capnp::Result<_>>()?,
            source_reference: value.get_source_reference()?.to_str()?.into(),
            image_digest: value.get_image_digest()?.to_str()?.into(),
            boot_bundle_reference: (!boot.is_empty()).then(|| boot.into()),
            preparation_format: value.get_preparation_format(),
            sandbox_policy: value
                .has_sandbox_policy()
                .then(|| read_policy(value.get_sandbox_policy()?))
                .transpose()?,
        })
    } else {
        None
    };
    let policy = reader
        .has_sandbox_policy()
        .then(|| read_policy(reader.get_sandbox_policy()?))
        .transpose()?;
    let assignment = reader
        .has_assignment()
        .then(|| read_assignment(reader.get_assignment()?))
        .transpose()?;

    Ok(ExecutionMetadata {
        resolved_execution: resolved,
        sandbox_policy: policy,
        execution_assignment: assignment,
    })
}

/// Writes the accepted backend and budget before instance creation or lease transfer.
pub(crate) fn write_assignment(
    value: &ExecutionAssignment,
    mut builder: wire::execution_assignment::Builder<'_>,
) {
    value
        .contract
        .write_capnp(builder.reborrow().init_contract());
    if let Some(platform) = &value.platform {
        let mut target = builder.reborrow().init_platform();
        target.set_architecture(&platform.architecture);
        target.set_image_manifest_digest(&platform.image_manifest_digest);
        target
            .set_boot_manifest_digest(platform.boot_manifest_digest.as_deref().unwrap_or_default());
    }

    write_resources(&value.resources, builder.init_resources());
}

/// Shares the exact host and application totals between lease and local ownership codecs.
pub(crate) fn write_resources(
    resources: &RuntimeReservation,
    mut target: wire::runtime_reservation::Builder<'_>,
) {
    target.set_application_cpu_millis(resources.application_cpu_millis);
    target.set_application_memory_bytes(resources.application_memory_bytes);
    target.set_reserved_cpu_millis(resources.reserved_cpu_millis);
    target.set_reserved_memory_bytes(resources.reserved_memory_bytes);
    target.set_guest_memory_bytes(resources.guest_memory_bytes);
    target.set_vcpus(resources.vcpus);
}

/// Validates saved arithmetic before a remote reservation can trust its resource totals.
pub(crate) fn read_assignment(
    reader: wire::execution_assignment::Reader<'_>,
) -> capnp::Result<ExecutionAssignment> {
    let contract = RuntimeSupportContract::read_capnp(reader.get_contract()?)?;
    let resources = read_resources(
        reader.get_resources()?,
        contract.overhead,
        contract.execution_platform == crate::workload::model::ExecutionPlatform::MicroVm,
        contract.feature_flags.iter().any(|flag| flag == "gpu"),
    )?;

    let platform = if reader.has_platform() {
        let value = reader.get_platform()?;
        let boot = value.get_boot_manifest_digest()?.to_str()?;
        Some(SelectedExecutionPlatform {
            architecture: value.get_architecture()?.to_str()?.into(),
            image_manifest_digest: value.get_image_manifest_digest()?.to_str()?.into(),
            boot_manifest_digest: (!boot.is_empty()).then(|| boot.into()),
        })
    } else {
        None
    };

    if let Some(platform) = &platform {
        platform
            .validate(
                contract.execution_platform == crate::workload::model::ExecutionPlatform::MicroVm,
            )
            .map_err(|error| capnp::Error::failed(error.to_string()))?;
    }

    Ok(ExecutionAssignment {
        contract,
        resources,
        platform,
    })
}

/// Rejects corrupt or undercharged host totals before admission or local recovery uses them.
pub(crate) fn read_resources(
    resources: wire::runtime_reservation::Reader<'_>,
    overhead: crate::runtime::resources::RuntimeOverhead,
    microvm: bool,
    gpu: bool,
) -> capnp::Result<RuntimeReservation> {
    let expected = overhead
        .reserve_workload(
            resources.get_application_cpu_millis(),
            resources.get_application_memory_bytes(),
            microvm,
            gpu,
        )
        .map_err(|error| capnp::Error::failed(error.to_string()))?;
    let resources = RuntimeReservation {
        application_cpu_millis: resources.get_application_cpu_millis(),
        application_memory_bytes: resources.get_application_memory_bytes(),
        reserved_cpu_millis: resources.get_reserved_cpu_millis(),
        reserved_memory_bytes: resources.get_reserved_memory_bytes(),
        guest_memory_bytes: resources.get_guest_memory_bytes(),
        vcpus: resources.get_vcpus(),
        overhead,
    };
    if expected != resources {
        return Err(capnp::Error::failed(
            "execution resource reservation does not match its runtime allowance".into(),
        ));
    }

    Ok(resources)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Saved platform choices and typed policies must survive both RPC and durable encoding.
    #[test]
    fn metadata_round_trip_preserves_execution_choices() {
        let (resolved, policy, assignment) = crate::workload::execution::test_execution_metadata();
        let mut message = capnp::message::Builder::new_default();
        write_metadata(
            Some(&resolved),
            Some(&policy),
            Some(&assignment),
            message.init_root(),
        );

        let decoded = read_metadata(message.get_root_as_reader().expect("metadata reader"))
            .expect("decode metadata");

        assert_eq!(decoded.resolved_execution, Some(resolved));
        assert_eq!(decoded.sandbox_policy, Some(policy));
        assert_eq!(decoded.execution_assignment, Some(assignment));
    }

    /// A peer cannot undercharge its saved host reservation by changing only the wire totals.
    #[test]
    fn assignment_rejects_inconsistent_resource_totals() {
        let (_, _, assignment) = crate::workload::execution::test_execution_metadata();
        let mut message = capnp::message::Builder::new_default();
        write_assignment(&assignment, message.init_root());
        message
            .get_root::<wire::execution_assignment::Builder<'_>>()
            .expect("assignment builder")
            .get_resources()
            .expect("resource builder")
            .set_reserved_memory_bytes(1);

        let result = read_assignment(message.get_root_as_reader().expect("assignment reader"));

        assert!(result.is_err());
    }

    /// Policy transport preserves optional grants, Linux filename bytes and an empty working directory.
    #[cfg(unix)]
    #[test]
    fn policy_preserves_non_unicode_paths_and_optional_directory() {
        use std::os::unix::ffi::OsStringExt;

        use crate::runtime::types::{
            RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathRule,
        };

        let policy = RuntimeSandboxPolicy {
            working_directory: Some(std::path::PathBuf::new()),
            filesystem: vec![
                RuntimeSandboxPathRule::file(
                    std::ffi::OsString::from_vec(b"/data/file-\xff".to_vec()),
                    RuntimeSandboxAccessMode::Read,
                )
                .optional(),
            ],
            network: RuntimeSandboxNetworkMode::Blocked,
        };
        let mut message = capnp::message::Builder::new_default();
        write_policy(&policy, message.init_root());

        let decoded = read_policy(message.get_root_as_reader().expect("policy reader"))
            .expect("decode policy");

        assert_eq!(decoded, policy);
    }
}
