use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Result, ensure};
use mantissa_sandbox_policy::MANTISSA_SANDBOX_POLICY_ENV_VAR;

use crate::model::{Configuration, MAX_CONFIGURATION_BYTES, MAX_SECRET_BYTES};

/// Rejects the complete configuration before filesystem, cgroup, or network setup changes
/// the guest.
pub(crate) fn validate(configuration: &Configuration) -> Result<()> {
    validate_command(&configuration.command)?;
    absolute_path(&configuration.directory)?;
    drive(
        &configuration.application.drive_id,
        &configuration.application.serial,
        &configuration.application.filesystem_uuid,
    )?;
    ensure!(
        configuration.application.drive_id == crate::model::APPLICATION_DRIVE_ID,
        "guest application disk must use its reserved drive identity"
    );
    ensure!(
        configuration.environment.len() <= 256
            && configuration.networks.len() <= 32
            && configuration.dns_servers.len() <= 8
            && configuration.mounts.len() <= 32
            && configuration.gpu_count <= 29
            && configuration.routes.len() <= 64
            && configuration.groups.len() <= 65_536
            && configuration.secrets.len() <= 64,
        "guest configuration exceeds supported limits"
    );
    ensure!(
        configuration.uid != u32::MAX
            && configuration.gid != u32::MAX
            && configuration.groups.iter().all(|group| *group != u32::MAX),
        "guest process IDs exceed Linux ownership limits"
    );
    ensure!(
        (1..=64).contains(&configuration.stop_signal),
        "invalid guest stop signal"
    );
    ensure!(
        configuration.limits.cpu_millis > 0
            && configuration.limits.cpu_millis <= 256_000
            && configuration.limits.memory_bytes >= 1024 * 1024
            && configuration.limits.processes > 0
            && configuration.limits.processes <= 1_000_000,
        "invalid guest application limits"
    );

    let mut names = HashSet::new();
    let mut bytes = configuration.command.iter().map(String::len).sum::<usize>();

    for (name, value) in &configuration.environment {
        ensure!(
            !name.is_empty()
                && !name.contains(['=', '\0'])
                && !value.contains('\0')
                && name != MANTISSA_SANDBOX_POLICY_ENV_VAR,
            "invalid or reserved guest environment variable"
        );
        ensure!(names.insert(name), "duplicate guest environment variable");
        bytes += name.len() + value.len();
    }

    ensure!(
        bytes <= 256 * 1024,
        "guest command and environment byte limit"
    );
    bytes += configuration.directory.len()
        + configuration.application.drive_id.len()
        + configuration.application.serial.len()
        + configuration.application.filesystem_uuid.len()
        + configuration.groups.len() * 4;

    let mut drives = HashSet::from([configuration.application.drive_id.as_str()]);
    let mut identities = HashSet::from([(
        configuration.application.serial.as_str(),
        uuid::Uuid::parse_str(&configuration.application.filesystem_uuid)?,
    )]);
    let mut targets = HashSet::new();

    for mount in &configuration.mounts {
        if let Some(owner) = mount.ownership {
            ensure!(
                owner.uid != u32::MAX && owner.gid != u32::MAX && owner.mode & !0o2777 == 0,
                "invalid guest volume root ownership or mode"
            );
        }

        drive(&mount.drive_id, &mount.serial, &mount.filesystem_uuid)?;
        ensure!(
            identities.insert((
                mount.serial.as_str(),
                uuid::Uuid::parse_str(&mount.filesystem_uuid)?
            )),
            "duplicate guest serial and filesystem UUID"
        );
        destination(&mount.target)?;
        ensure!(
            !Path::new(&mount.target).starts_with("/tmp"),
            "guest persistent mount conflicts with application tmpfs"
        );
        ensure!(
            drives.insert(&mount.drive_id),
            "duplicate guest drive identity"
        );
        ensure!(
            targets.insert(&mount.target),
            "duplicate guest mount target"
        );
        bytes += mount.target.len()
            + mount.drive_id.len()
            + mount.serial.len()
            + mount.filesystem_uuid.len();
    }

    let mut secret_bytes = 0;

    for secret in &configuration.secrets {
        destination(&secret.target)?;
        ensure!(
            targets.insert(&secret.target),
            "guest secret conflicts with another mount target"
        );
        ensure!(
            secret.mode & !0o777 == 0 && secret.uid != u32::MAX && secret.gid != u32::MAX,
            "invalid guest secret ownership or permissions"
        );
        secret_bytes += secret.bytes.len();
        bytes += secret.target.len() + secret.bytes.len();
    }

    ensure!(secret_bytes <= MAX_SECRET_BYTES, "guest secret byte limit");
    let mut destinations: Vec<_> = targets.iter().map(|target| target.as_str()).collect();
    destinations.sort_unstable();

    for secret in &configuration.secrets {
        let prefix = format!("{}/", secret.target.trim_end_matches('/'));
        let index = destinations.partition_point(|target| *target < prefix.as_str());
        ensure!(
            destinations
                .get(index)
                .is_none_or(|target| !target.starts_with(&prefix)),
            "guest secret would hide another mount destination"
        );
    }

    if let Some(policy) = &configuration.sandbox {
        ensure!(
            policy.filesystem.len() <= 256,
            "guest sandbox rule count limit"
        );
        let encoded = policy.encode_env_value()?;
        ensure!(
            encoded.len() <= 128 * 1024,
            "guest sandbox policy byte limit"
        );
        bytes += encoded.len();
        if let Some(directory) = &policy.working_directory {
            ensure!(
                directory == Path::new(&configuration.directory),
                "guest sandbox working directory differs from the process directory"
            );
        }

        for rule in &policy.filesystem {
            absolute_path(
                rule.path
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("guest sandbox path encoding"))?,
            )?;
        }
    }

    validate_networks(configuration)?;
    ensure!(
        bytes <= MAX_CONFIGURATION_BYTES,
        "guest configuration byte limit"
    );

    Ok(())
}

/// Bounds command arguments before allocating an exec request or constructing a child
/// process.
pub(crate) fn validate_command(command: &[String]) -> Result<()> {
    ensure!(
        !command.is_empty() && !command[0].is_empty(),
        "guest command is empty"
    );
    ensure!(
        command.len() <= 1024 && command.iter().map(String::len).sum::<usize>() <= 128 * 1024,
        "guest command exceeds supported limits"
    );
    ensure!(
        command.iter().all(|value| !value.contains('\0')),
        "guest command contains a NUL byte"
    );

    Ok(())
}

/// Checks stable drive serials and UUIDs before any guest device lookup or raw metadata
/// read.
fn drive(id: &str, serial: &str, uuid: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 20
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "invalid guest drive identity"
    );
    ensure!(
        !serial.is_empty()
            && serial.len() <= 20
            && serial.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid guest drive serial"
    );
    ensure!(
        uuid::Uuid::parse_str(uuid).is_ok(),
        "invalid guest filesystem UUID"
    );

    Ok(())
}

/// Requires a normalized absolute path so overlaps cannot be hidden by parent components.
fn absolute_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path.len() <= 4096
            && !path.contains('\0')
            && (path == "/"
                || path.split('/').skip(1).all(|part| !part.is_empty()
                    && !matches!(part, "." | "..")
                    && part.len() <= 255)),
        "guest path must be normalized and absolute"
    );

    Ok(())
}

/// Keeps host-supplied mounts away from the guest's protected devices and control
/// components.
fn destination(path: &str) -> Result<()> {
    absolute_path(path)?;
    ensure!(
        path != "/",
        "guest mount cannot replace the application root"
    );
    ensure!(
        !Path::new(path).starts_with("/etc/resolv.conf"),
        "guest mount conflicts with the configured resolver"
    );

    for protected in [
        "/dev",
        "/proc",
        "/sys",
        "/mantissa-sandbox-init",
        "/mantissa-nvidia",
    ] {
        let path = Path::new(path);
        let protected = Path::new(protected);
        ensure!(
            !path.starts_with(protected) && !protected.starts_with(path),
            "guest mount conflicts with a protected path"
        );
    }

    Ok(())
}

/// Rejects conflicting interfaces and routes before any netlink operation can partially
/// apply them.
fn validate_networks(configuration: &Configuration) -> Result<()> {
    let mut addresses = HashSet::new();
    let mut mtus = HashMap::new();

    for network in &configuration.networks {
        ensure!(
            network.mac[0] & 1 == 0 && network.mac != [0; 6],
            "guest network needs a unicast MAC"
        );
        ensure!(
            network.prefix <= if network.address.is_ipv4() { 32 } else { 128 },
            "invalid guest network prefix"
        );
        let minimum = if network.address.is_ipv4() { 68 } else { 1280 };
        ensure!(
            (minimum..=65535).contains(&network.mtu),
            "guest network MTU is out of range"
        );
        ensure!(
            addresses.insert(network.address),
            "duplicate guest network address"
        );

        if let Some(previous) = mtus.insert(network.mac, network.mtu) {
            ensure!(
                previous == network.mtu,
                "guest interface has conflicting MTUs"
            );
        }
    }

    let mut routes = HashSet::new();

    for route in &configuration.routes {
        ensure!(
            configuration
                .networks
                .iter()
                .any(|network| network.mac == route.mac
                    && network.address.is_ipv4() == route.destination.is_ipv4()),
            "guest route has no configured interface for its address family"
        );
        let bits = if route.destination.is_ipv4() { 32 } else { 128 };
        ensure!(route.prefix <= bits, "invalid guest route prefix");
        ensure!(
            route
                .gateway
                .is_none_or(|gateway| gateway.is_ipv4() == route.destination.is_ipv4()
                    && !gateway.is_unspecified()
                    && !gateway.is_multicast()),
            "invalid guest route gateway"
        );
        let network = match route.destination {
            IpAddr::V4(address) => u128::from(u32::from(address)),
            IpAddr::V6(address) => u128::from(address),
        };
        let host_bits = u32::from(bits - route.prefix);
        let mask = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
        ensure!(
            network & mask == 0,
            "guest route destination contains host bits"
        );
        ensure!(
            routes.insert((route.mac, route.destination, route.prefix)),
            "duplicate guest route"
        );
    }

    Ok(())
}
