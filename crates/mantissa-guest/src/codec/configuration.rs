use anyhow::{Result, ensure};
use mantissa_protocol::guest as wire;

use super::{command, put_command};
use crate::model::{
    ApplicationDisk, BlockMount, Configuration, Filesystem, Limits, MountOwnership, Network, Route,
    SecretFile,
};

/// Encodes the workload settings sent before the supervisor can accept start.
pub(crate) fn put_configuration(
    mut out: wire::configuration::Builder<'_>,
    value: &Configuration,
) -> Result<()> {
    put_command(
        out.reborrow().init_command(value.command.len() as u32),
        &value.command,
    );

    let mut environment = out
        .reborrow()
        .init_environment(value.environment.len() as u32);

    for (index, (name, value)) in value.environment.iter().enumerate() {
        let mut entry = environment.reborrow().get(index as u32);
        entry.set_name(name);
        entry.set_value(value);
    }

    out.set_directory(&value.directory);
    out.set_uid(value.uid);
    out.set_gid(value.gid);
    out.set_gpu_count(value.gpu_count);
    out.set_open_stdin(value.open_stdin);
    out.set_tty(value.tty);

    let mut networks = out.reborrow().init_networks(value.networks.len() as u32);

    for (index, value) in value.networks.iter().enumerate() {
        let mut entry = networks.reborrow().get(index as u32);
        entry.set_mac(&value.mac);
        entry.set_address(value.address.to_string());
        entry.set_prefix(value.prefix);
        entry.set_mtu(value.mtu);
    }

    let mut dns = out
        .reborrow()
        .init_dns_servers(value.dns_servers.len() as u32);

    for (index, address) in value.dns_servers.iter().enumerate() {
        dns.set(index as u32, address.to_string());
    }

    let mut application = out.reborrow().init_application();
    application.set_drive_id(&value.application.drive_id);
    application.set_serial(&value.application.serial);
    application.set_filesystem_uuid(&value.application.filesystem_uuid);

    let mut mounts = out.reborrow().init_mounts(value.mounts.len() as u32);

    for (index, value) in value.mounts.iter().enumerate() {
        let mut entry = mounts.reborrow().get(index as u32);
        entry.set_drive_id(&value.drive_id);
        entry.set_serial(&value.serial);
        entry.set_filesystem(filesystem_wire(value.filesystem));
        entry.set_filesystem_uuid(&value.filesystem_uuid);
        entry.set_target(&value.target);
        entry.set_read_only(value.read_only);
        if let Some(owner) = value.ownership {
            let mut ownership = entry.init_ownership();
            ownership.set_uid(owner.uid);
            ownership.set_gid(owner.gid);
            ownership.set_mode(owner.mode);
        }
    }

    let mut routes = out.reborrow().init_routes(value.routes.len() as u32);

    for (index, value) in value.routes.iter().enumerate() {
        let mut entry = routes.reborrow().get(index as u32);
        entry.set_mac(&value.mac);
        entry.set_destination(value.destination.to_string());
        entry.set_prefix(value.prefix);
        if let Some(gateway) = value.gateway {
            entry.set_gateway(gateway.to_string());
        }
    }

    let mut groups = out.reborrow().init_groups(value.groups.len() as u32);

    for (index, group) in value.groups.iter().enumerate() {
        groups.set(index as u32, *group);
    }

    out.set_stop_signal(value.stop_signal);
    let mut limits = out.reborrow().init_limits();
    limits.set_cpu_millis(value.limits.cpu_millis);
    limits.set_memory_bytes(value.limits.memory_bytes);
    limits.set_processes(value.limits.processes);

    let mut secrets = out.reborrow().init_secrets(value.secrets.len() as u32);

    for (index, value) in value.secrets.iter().enumerate() {
        let mut entry = secrets.reborrow().get(index as u32);
        entry.set_target(&value.target);
        entry.set_bytes(value.bytes.as_slice());
        entry.set_mode(value.mode);
        entry.set_uid(value.uid);
        entry.set_gid(value.gid);
    }

    if let Some(policy) = &value.sandbox {
        super::policy::put(out.init_sandbox_policy(), policy)?;
    }

    Ok(())
}

/// Validates wire list sizes before allocating the host's workload configuration.
pub(crate) fn configuration(value: wire::configuration::Reader<'_>) -> Result<Configuration> {
    let environment = value.get_environment()?;
    let networks = value.get_networks()?;
    let dns = value.get_dns_servers()?;
    let mounts = value.get_mounts()?;
    let routes = value.get_routes()?;
    let groups = value.get_groups()?;
    let secrets = value.get_secrets()?;
    ensure!(
        environment.len() <= 256
            && networks.len() <= 32
            && dns.len() <= 8
            && mounts.len() <= 32
            && routes.len() <= 64
            && groups.len() <= 65_536
            && secrets.len() <= 64,
        "guest configuration exceeds supported limits"
    );

    configuration_bytes(value)?;

    secrets.iter().try_fold(0usize, |bytes, entry| {
        let bytes = bytes + entry.get_bytes()?.len();
        ensure!(
            bytes <= crate::model::MAX_SECRET_BYTES,
            "guest secret byte limit"
        );

        Ok::<_, anyhow::Error>(bytes)
    })?;

    let application = value.get_application()?;
    let limits = value.get_limits()?;

    let configuration = Configuration {
        command: command(value.get_command()?)?,
        environment: environment
            .iter()
            .map(|entry| {
                Ok((
                    entry.get_name()?.to_str()?.into(),
                    entry.get_value()?.to_str()?.into(),
                ))
            })
            .collect::<Result<_>>()?,
        directory: value.get_directory()?.to_str()?.into(),
        uid: value.get_uid(),
        gid: value.get_gid(),
        gpu_count: value.get_gpu_count(),
        open_stdin: value.get_open_stdin(),
        tty: value.get_tty(),
        networks: networks
            .iter()
            .map(|entry| {
                Ok(Network {
                    mac: entry.get_mac()?.try_into()?,
                    address: entry.get_address()?.to_str()?.parse()?,
                    prefix: entry.get_prefix(),
                    mtu: entry.get_mtu(),
                })
            })
            .collect::<Result<_>>()?,
        dns_servers: dns
            .iter()
            .map(|entry| Ok(entry?.to_str()?.parse()?))
            .collect::<Result<_>>()?,
        application: ApplicationDisk {
            drive_id: application.get_drive_id()?.to_str()?.into(),
            serial: application.get_serial()?.to_str()?.into(),
            filesystem_uuid: application.get_filesystem_uuid()?.to_str()?.into(),
        },
        mounts: mounts
            .iter()
            .map(|entry| {
                let ownership = if entry.has_ownership() {
                    let owner = entry.get_ownership()?;
                    Some(MountOwnership {
                        uid: owner.get_uid(),
                        gid: owner.get_gid(),
                        mode: owner.get_mode(),
                    })
                } else {
                    None
                };

                Ok(BlockMount {
                    drive_id: entry.get_drive_id()?.to_str()?.into(),
                    serial: entry.get_serial()?.to_str()?.into(),
                    filesystem: filesystem(entry.get_filesystem()?),
                    filesystem_uuid: entry.get_filesystem_uuid()?.to_str()?.into(),
                    target: entry.get_target()?.to_str()?.into(),
                    read_only: entry.get_read_only(),
                    ownership,
                })
            })
            .collect::<Result<_>>()?,
        routes: routes
            .iter()
            .map(|entry| {
                let gateway = entry.get_gateway()?.to_str()?;

                Ok(Route {
                    mac: entry.get_mac()?.try_into()?,
                    destination: entry.get_destination()?.to_str()?.parse()?,
                    prefix: entry.get_prefix(),
                    gateway: if gateway.is_empty() {
                        None
                    } else {
                        Some(gateway.parse()?)
                    },
                })
            })
            .collect::<Result<_>>()?,
        groups: groups.iter().collect(),
        stop_signal: value.get_stop_signal(),
        limits: Limits {
            cpu_millis: limits.get_cpu_millis(),
            memory_bytes: limits.get_memory_bytes(),
            processes: limits.get_processes(),
        },
        secrets: secrets
            .iter()
            .map(|entry| {
                Ok(SecretFile {
                    target: entry.get_target()?.to_str()?.into(),
                    bytes: entry.get_bytes()?.to_vec().into(),
                    mode: entry.get_mode(),
                    uid: entry.get_uid(),
                    gid: entry.get_gid(),
                })
            })
            .collect::<Result<_>>()?,
        sandbox: value
            .has_sandbox_policy()
            .then(|| super::policy::read(value.get_sandbox_policy()?))
            .transpose()?,
    };

    crate::linux::validate(&configuration)?;

    Ok(configuration)
}

/// Keeps mount filesystem selection typed on both sides of the guest connection.
fn filesystem_wire(value: Filesystem) -> wire::Filesystem {
    match value {
        Filesystem::Ext4 => wire::Filesystem::Ext4,
        Filesystem::Xfs => wire::Filesystem::Xfs,
    }
}

/// Rejects unknown filesystem enum values before any guest block device is opened.
fn filesystem(value: wire::Filesystem) -> Filesystem {
    match value {
        wire::Filesystem::Ext4 => Filesystem::Ext4,
        wire::Filesystem::Xfs => Filesystem::Xfs,
    }
}

/// Checks text and sensitive payload sizes before cloning any decoded configuration into
/// owned memory.
fn configuration_bytes(value: wire::configuration::Reader<'_>) -> Result<()> {
    let mut bytes = value.get_directory()?.len() + value.get_groups()?.len() as usize * 4;
    if value.has_sandbox_policy() {
        let policy = value.get_sandbox_policy()?;
        let paths = policy.get_paths()?;
        ensure!(paths.len() <= 256, "guest sandbox rule count limit");
        let mut policy_bytes = policy.get_working_directory()?.len();

        for path in paths {
            policy_bytes += path.get_path()?.len();
        }

        ensure!(
            policy_bytes <= 128 * 1024,
            "guest sandbox policy byte limit"
        );
        bytes += policy_bytes;
    }
    let application = value.get_application()?;
    bytes += application.get_drive_id()?.len()
        + application.get_serial()?.len()
        + application.get_filesystem_uuid()?.len();

    for argument in value.get_command()? {
        bytes += argument?.len();
    }

    for entry in value.get_environment()? {
        bytes += entry.get_name()?.len() + entry.get_value()?.len();
    }

    for entry in value.get_mounts()? {
        bytes += entry.get_drive_id()?.len()
            + entry.get_serial()?.len()
            + entry.get_filesystem_uuid()?.len()
            + entry.get_target()?.len();
    }

    for entry in value.get_networks()? {
        bytes += entry.get_address()?.len() + entry.get_mac()?.len();
    }

    for entry in value.get_routes()? {
        bytes +=
            entry.get_destination()?.len() + entry.get_gateway()?.len() + entry.get_mac()?.len();
    }

    for entry in value.get_dns_servers()? {
        bytes += entry?.len();
    }

    for entry in value.get_secrets()? {
        bytes += entry.get_target()?.len() + entry.get_bytes()?.len();
    }

    ensure!(
        bytes <= crate::model::MAX_CONFIGURATION_BYTES,
        "guest configuration byte limit"
    );

    Ok(())
}
