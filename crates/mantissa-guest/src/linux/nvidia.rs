//! Initializes the signed compute driver before PID 1 accepts workload requests.

use std::fs::{self, File};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use nix::kmod::{ModuleInitFlags, finit_module};
use nix::sys::stat::{Mode, SFlag, makedev, mknod};

/// Loads the two trusted modules in dependency order. A standard guest has
/// neither the driver directory nor kernel support for loading modules.
pub(super) fn initialize() -> Result<()> {
    let root = Path::new("/nvidia");
    if !root.try_exists()? {
        return Ok(());
    }

    for module in crate::nvidia::MODULES {
        let file = File::open(root.join(module))?;
        finit_module(file, c"", ModuleInitFlags::empty())
            .with_context(|| format!("load NVIDIA guest module {module}"))?;
    }

    // No application or later control request may add code to the kernel.
    fs::write("/proc/sys/kernel/modules_disabled", "1")?;

    // Some applications look up the unversioned names with dlopen.
    for library in ["libcuda.so", "libnvidia-ml.so"] {
        std::os::unix::fs::symlink(format!("{library}.1"), root.join("lib").join(library))?;
    }

    // The guest has no udev. Resolve the UVM major for this boot and use
    // the card minors assigned by the driver, independent of host PCI order.
    let devices = fs::read_to_string("/proc/devices")?;
    let uvm = uvm_major(&devices)?;
    create_device("nvidia-uvm", uvm, 0)?;
    create_device("nvidiactl", 195, 255)?;

    for entry in fs::read_dir("/proc/driver/nvidia/gpus")? {
        let information = fs::read_to_string(entry?.path().join("information"))?;
        let minor = card_minor(&information)?;
        create_device(&format!("nvidia{minor}"), 195, minor)?;
    }

    Ok(())
}

/// Identifies the dynamic character device registered by the unified memory driver.
fn uvm_major(devices: &str) -> Result<u64> {
    devices
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let major = fields.next()?;
            (fields.next()? == "nvidia-uvm").then_some(major)
        })
        .context("NVIDIA unified memory driver did not register a device")?
        .parse()
        .context("invalid NVIDIA unified memory major")
}

/// Reads the GPU minor from the driver's report and excludes the control device.
fn card_minor(information: &str) -> Result<u64> {
    let minor = information
        .lines()
        .find_map(|line| line.strip_prefix("Device Minor:"))
        .context("missing NVIDIA device minor")?
        .trim()
        .parse::<u64>()?;
    ensure!(minor < 255, "invalid NVIDIA device minor");
    Ok(minor)
}

/// Creates a private compute node or verifies a node already supplied by devtmpfs.
fn create_device(name: &str, major: u64, minor: u64) -> Result<()> {
    let path = Path::new("/dev").join(name);
    let device = makedev(major, minor);
    if !path.try_exists()? {
        mknod(&path, SFlag::S_IFCHR, Mode::S_IRUSR | Mode::S_IWUSR, device)?;
    }

    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.file_type().is_char_device() && metadata.rdev() == device,
        "unexpected guest device {name}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guest uses Linux's current assignments even when card minors are sparse.
    #[test]
    fn resolves_nvidia_device_numbers() -> Result<()> {
        let devices = "Character devices:\n235 nvidia-uvm-tools\n241 nvidia-uvm\n";
        let information = "Model: Test GPU\nDevice Minor: \t 7\n";

        assert_eq!(uvm_major(devices)?, 241);
        assert_eq!(card_minor(information)?, 7);

        assert!(uvm_major("235 nvidia-uvm-tools").is_err());
        assert!(card_minor("Device Minor: 255").is_err());
        Ok(())
    }
}
