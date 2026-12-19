use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use nix::sys::stat::{Mode, SFlag, mknod};

use super::RuntimeInstanceRecord;
use crate::gpu::{VFIO_PREFIX, valid_pci_address};

/// Find GPUs a worker can attach at boot. Discovery failures only exclude
/// devices so ordinary VMs and recovery remain available.
pub(super) fn discover(
    configured: Option<&[String]>,
    records: &[RuntimeInstanceRecord],
) -> Vec<String> {
    let owned = records
        .iter()
        .flat_map(|record| &record.gpu_device_ids)
        .filter_map(|id| id.strip_prefix(VFIO_PREFIX))
        .collect();

    discover_at(Path::new("/"), configured, &owned)
}

/// Apply the worker's selection before checking device access. An explicit
/// list must never fall back to automatic discovery if its devices are absent.
fn discover_at(root: &Path, configured: Option<&[String]>, owned: &HashSet<&str>) -> Vec<String> {
    let candidates = match configured {
        Some(addresses) => addresses.to_vec(),
        None => match bound_gpus(root) {
            Ok(addresses) => addresses,
            Err(error) => {
                tracing::warn!(target: "gpu", "cannot list vfio-pci GPUs: {error:#}");
                return Vec::new();
            }
        },
    };

    if candidates.is_empty() {
        return Vec::new();
    }

    if let Err(error) = check_vfio(root) {
        tracing::warn!(target: "gpu", "Firecracker GPU access is unavailable: {error:#}");
        return Vec::new();
    }

    let mut available = Vec::new();
    for address in candidates {
        let recovered = owned.contains(address.as_str());
        match check_device(root, &address, recovered) {
            Ok(_) => available.push(address),
            Err(error) => {
                tracing::warn!(target: "gpu", "excluding Firecracker GPU {address}: {error:#}");
            }
        }
    }

    available.sort_unstable();
    available
}

/// Only NVIDIA compute drivers are packaged in the GPU guest.
fn is_nvidia(device: &Path) -> bool {
    fs::read_to_string(device.join("vendor")).is_ok_and(|id| id.trim() == "0x10de")
}

/// Enumerate NVIDIA display controllers bound to vfio-pci. The driver directory
/// also contains control files and devices such as network adapters.
fn bound_gpus(root: &Path) -> Result<Vec<String>> {
    let entries = match fs::read_dir(root.join("sys/bus/pci/drivers/vfio-pci")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };

    let mut addresses = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Ok(address) = entry.file_name().into_string() else {
            continue;
        };

        if !valid_pci_address(&address) {
            continue;
        }

        // A device can disappear between reading the directory and its class.
        if fs::read_to_string(entry.path().join("class"))
            .is_ok_and(|class| class.starts_with("0x03"))
            && is_nvidia(&entry.path())
        {
            addresses.push(address);
        }
    }

    Ok(addresses)
}

/// Resolve scheduler IDs against the worker inventory before granting any
/// device access. A workload cannot supply its own host device path.
pub(super) fn validate(ids: &[String], available: &[String]) -> Result<()> {
    let mut seen = HashSet::new();
    for id in ids {
        let address = pci_address(id)?;
        ensure!(
            available
                .binary_search_by(|entry| entry.as_str().cmp(address))
                .is_ok(),
            "Firecracker GPU {address} is unavailable"
        );
        ensure!(seen.insert(address), "repeated Firecracker GPU {address}");
    }

    Ok(())
}

/// Recover the canonical host address from a durable GPU reservation.
pub(super) fn pci_address(id: &str) -> Result<&str> {
    id.strip_prefix(VFIO_PREFIX)
        .filter(|address| valid_pci_address(address))
        .context("invalid Firecracker GPU device ID")
}

/// Require the VFIO container interface and safe host settings before
/// inspecting groups or granting any device to a jailed process.
fn check_vfio(root: &Path) -> Result<u64> {
    for name in [
        "sys/module/vfio/parameters/enable_unsafe_noiommu_mode",
        "sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts",
    ] {
        let parameter = root.join(name);
        if parameter.try_exists()? {
            ensure!(
                fs::read_to_string(parameter)?.trim() == "N",
                "unsafe VFIO parameter {name} must be disabled"
            );
        }
    }

    device_number(&root.join("dev/vfio/vfio"))
}

struct VfioGroup {
    name: String,
    number: u64,
}

/// Recheck isolation and device access at discovery and immediately before
/// launch. A GPU can change drivers after the worker advertised it.
fn check_device(root: &Path, address: &str, recovered: bool) -> Result<VfioGroup> {
    ensure!(valid_pci_address(address), "invalid GPU PCI address");
    let device = root.join("sys/bus/pci/devices").join(address);
    let group = isolated_gpu_group(&device)?;

    // Firecracker rejects devices that only provide MSI or pin interrupts.
    let mut config = [0; 256];
    fs::File::open(device.join("config"))?.read_exact(&mut config)?;
    ensure!(supports_msix(&config), "GPU lacks MSI-X interrupts");

    let name = group.to_string();
    let group_path = root.join("dev/vfio").join(&name);
    let number = device_number(&group_path)?;

    // Linux permits one open file per VFIO group. A surviving VM already
    // holds its group and must be able to return the card after cleanup.
    if !recovered {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&group_path)
            .with_context(|| format!("VFIO group {group} is busy or inaccessible"))?;
        ensure!(
            file.metadata()?.rdev() == number,
            "VFIO group {group} changed during discovery"
        );
    }

    Ok(VfioGroup { name, number })
}

const PCI_CAPABILITY_LIST: usize = 0x34;
const PCI_CAP_ID_MSIX: u8 = 0x11;

/// Check the standard PCI capability list before offering a device for a lease.
fn supports_msix(config: &[u8; 256]) -> bool {
    const HEADER_SIZE: usize = 64;
    const ALIGNMENT: usize = 4;
    let mut offset = usize::from(config[PCI_CAPABILITY_LIST]);

    // Each aligned entry starts with an ID and a link. Bound the walk by
    // the space after the header so a malformed cycle cannot stall discovery.
    for _ in 0..(config.len() - HEADER_SIZE) / ALIGNMENT {
        if !(HEADER_SIZE..config.len()).contains(&offset) || !offset.is_multiple_of(ALIGNMENT) {
            return false;
        }

        if config[offset] == PCI_CAP_ID_MSIX {
            return true;
        }

        offset = usize::from(config[offset + 1]);
    }

    false
}

/// A VFIO descriptor grants access to the entire IOMMU group. Require the
/// GPU to be its only member so no sibling device reaches the same jail.
fn isolated_gpu_group(device: &Path) -> Result<u32> {
    let class = fs::read_to_string(device.join("class"))?;
    ensure!(
        class.starts_with("0x03"),
        "expected a PCI display controller"
    );

    ensure!(is_nvidia(device), "Firecracker requires an NVIDIA GPU");

    let driver = fs::read_link(device.join("driver"))?;
    ensure!(driver.ends_with("vfio-pci"), "GPU is not bound to vfio-pci");
    ensure!(device.join("reset").exists(), "GPU lacks PCI reset support");

    let link = device.join("iommu_group");
    let group = fs::read_link(&link)?;
    let group = group
        .file_name()
        .and_then(|name| name.to_str())
        .context("missing IOMMU group number")?
        .parse::<u32>()?;

    let mut members = fs::read_dir(link.join("devices"))?;
    let member = members.next().context("empty IOMMU group")??;
    ensure!(
        Some(member.file_name().as_os_str()) == device.file_name() && members.next().is_none(),
        "GPU shares its IOMMU group with another device"
    );

    Ok(group)
}

/// Read the kernel-assigned device number without following a replacement symlink.
fn device_number(path: &Path) -> Result<u64> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    ensure!(
        metadata.file_type().is_char_device(),
        "invalid VFIO device {}",
        path.display()
    );

    Ok(metadata.rdev())
}

/// Make private device nodes so the jail UID never owns the host's VFIO files.
fn grant_device(root: &Path, name: &str, uid: u32, number: u64) -> Result<()> {
    let target = root.join("dev/vfio").join(name);
    mknod(
        &target,
        SFlag::S_IFCHR,
        Mode::S_IRUSR | Mode::S_IWUSR,
        number,
    )?;
    chown(target, Some(uid), Some(uid))?;

    Ok(())
}

/// Expose only the assigned groups and the PCI links Firecracker reads to
/// find them. Removing the jail removes all of these entries.
pub(super) fn prepare_jail(root: &Path, ids: &[String], uid: u32) -> Result<()> {
    expose_devices(Path::new("/"), root, ids, uid)
}

/// Create private nodes using the numbers verified on this host. A stale
/// assignment must fail before the VMM can start with the wrong hardware.
fn expose_devices(host: &Path, root: &Path, ids: &[String], uid: u32) -> Result<()> {
    let control = check_vfio(host)?;

    // Give the jailed process search permission even under a restrictive umask.
    for path in [
        "dev",
        "dev/vfio",
        "sys",
        "sys/bus",
        "sys/bus/pci",
        "sys/bus/pci/devices",
    ] {
        let directory = root.join(path);
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o711))?;
    }

    grant_device(root, "vfio", uid, control)?;

    for id in ids {
        let address = pci_address(id)?;
        let group = check_device(host, address, false)?;
        grant_device(root, &group.name, uid, group.number)?;

        let device = root.join("sys/bus/pci/devices").join(address);
        fs::create_dir(&device)?;
        fs::set_permissions(&device, fs::Permissions::from_mode(0o711))?;
        symlink(
            format!("/sys/kernel/iommu_groups/{}", group.name),
            device.join("iommu_group"),
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests;
