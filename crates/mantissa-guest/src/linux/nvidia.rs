//! Initializes the signed compute driver before PID 1 accepts workload requests.

use std::fs::{self, File};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use mantissa_sandbox_policy::{
    NvidiaComputeDevices, RuntimeSandboxAccessMode, RuntimeSandboxPathRule, RuntimeSandboxPolicy,
};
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

    for minor in card_minors(Path::new("/proc/driver/nvidia/gpus"))? {
        create_device(&format!("nvidia{minor}"), 195, minor.into())?;
    }

    Ok(())
}

/// Resolves the workload's device mounts and sandbox grants from the
/// guest driver before the supervisor accepts a configuration.
pub(crate) fn assigned_devices(count: u32) -> Result<NvidiaComputeDevices> {
    if count == 0 {
        return Ok(NvidiaComputeDevices::default());
    }

    let devices = compute_devices(
        Path::new("/sys/bus/pci/devices"),
        Path::new("/proc/driver/nvidia/gpus"),
        count,
    )?;

    for path in devices.paths() {
        let node = fs::symlink_metadata(path)?;
        ensure!(
            node.file_type().is_char_device(),
            "invalid guest GPU device {path}"
        );
    }

    Ok(devices)
}

/// Lets sandboxed processes use the mounted driver and query its device
/// numbers and parameters without granting access to the rest of procfs.
pub(crate) fn grant_gpu_access(policy: &mut RuntimeSandboxPolicy, devices: &NvidiaComputeDevices) {
    if devices.paths().is_empty() {
        return;
    }

    devices.grant_access(policy);

    let read = RuntimeSandboxAccessMode::Read;
    policy.filesystem.extend([
        RuntimeSandboxPathRule::directory("/mantissa-nvidia", read),
        RuntimeSandboxPathRule::directory("/proc/driver/nvidia/gpus", read),
        RuntimeSandboxPathRule::file("/proc/driver/nvidia/params", read),
        RuntimeSandboxPathRule::file("/proc/devices", read),
    ]);
}

/// Checks that every assigned PCI card has a driver and a distinct compute
/// device. Guest device numbers can differ from the host's assignments.
fn compute_devices(pci: &Path, gpus: &Path, count: u32) -> Result<NvidiaComputeDevices> {
    let mut detected = 0;
    for entry in fs::read_dir(pci)? {
        let device = entry?.path();
        if !fs::read_to_string(device.join("class"))?.starts_with("0x03") {
            continue;
        }

        let driver =
            fs::read_link(device.join("driver")).context("assigned GPU has no guest driver")?;
        ensure!(
            driver.ends_with("nvidia"),
            "assigned GPU requires the NVIDIA driver"
        );
        detected += 1;
    }

    ensure!(
        detected == count,
        "guest detected {detected} of {count} assigned GPUs"
    );

    let minors = card_minors(gpus)?;
    ensure!(
        minors.len() == count as usize,
        "NVIDIA driver did not register every assigned GPU"
    );

    Ok(NvidiaComputeDevices::from_minors(&minors))
}

/// Reads the cards registered by the driver in a stable order so retried
/// configurations produce the same device mounts and sandbox rules.
fn card_minors(gpus: &Path) -> Result<Vec<u32>> {
    let mut minors = Vec::new();
    for entry in fs::read_dir(gpus)? {
        let information = fs::read_to_string(entry?.path().join("information"))?;
        minors.push(card_minor(&information)?);
    }

    minors.sort_unstable();
    ensure!(
        minors.windows(2).all(|pair| pair[0] != pair[1]),
        "duplicate NVIDIA device minor"
    );

    Ok(minors)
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
fn card_minor(information: &str) -> Result<u32> {
    let minor = information
        .lines()
        .find_map(|line| line.strip_prefix("Device Minor:"))
        .context("missing NVIDIA device minor")?
        .trim()
        .parse::<u32>()?;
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

    /// Only driver-reported cards can contribute compute devices to a
    /// workload. The PCI inventory and the reservation must agree.
    #[test]
    fn gpu_devices_follow_the_driver_and_reserved_count() -> Result<()> {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir()?;
        let pci = root.path().join("pci");
        let gpu = pci.join("0000:00:01.0");
        let network = pci.join("0000:00:02.0");
        fs::create_dir_all(&gpu)?;
        fs::create_dir_all(&network)?;
        fs::write(gpu.join("class"), "0x030200")?;
        fs::write(network.join("class"), "0x020000")?;
        symlink("nvidia", gpu.join("driver"))?;

        let gpus = root.path().join("gpus");
        let report = gpus.join("0000:00:01.0");
        fs::create_dir_all(&report)?;
        fs::write(report.join("information"), "Device Minor: 7")?;

        let devices = compute_devices(&pci, &gpus, 1)?;
        assert_eq!(
            devices.paths(),
            ["/dev/nvidia7", "/dev/nvidiactl", "/dev/nvidia-uvm"]
        );
        assert!(
            compute_devices(&pci, &gpus, 2).is_err(),
            "accepted a missing GPU"
        );

        let second = gpus.join("0000:00:03.0");
        fs::create_dir(&second)?;
        fs::write(second.join("information"), "Device Minor: 7")?;
        assert!(card_minors(&gpus).is_err(), "accepted a duplicate device");

        fs::write(second.join("information"), "Device Minor: 2")?;
        assert_eq!(card_minors(&gpus)?, [2, 7], "unstable device ordering");
        assert!(
            compute_devices(&pci, &gpus, 1).is_err(),
            "exposed an extra card reported by the driver"
        );

        fs::remove_file(gpu.join("driver"))?;
        let error = compute_devices(&pci, &gpus, 1).expect_err("accepted an unbound GPU");
        assert!(error.to_string().contains("no guest driver"), "{error}");

        Ok(())
    }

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
