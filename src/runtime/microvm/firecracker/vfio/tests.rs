use super::*;

/// Only unique GPU addresses in the discovered inventory can reach the jail or VMM.
#[test]
fn firecracker_gpu_bindings_require_a_discovered_device() {
    let address = "0000:ab:1f.7";
    let available = [address.to_owned()];
    let assigned = format!("vfio:{address}");

    validate(std::slice::from_ref(&assigned), &available).unwrap();
    assert_eq!(pci_address(&assigned).unwrap(), address);
    assert!(validate(&[assigned.clone(), assigned], &available).is_err());

    assert!(validate(&["vfio:0000:01:00.0".into()], &available).is_err());

    for rejected in [
        "GPU-docker",
        "vfio:0000:ab:20.0",
        "vfio:0000:ab:1f.8",
        "vfio:0000:AB:1f.7",
        "vfio:../../dev/vfio",
    ] {
        assert!(
            pci_address(rejected).is_err(),
            "unexpected GPU assignment {rejected}"
        );
    }
}

/// Only a reachable MSI-X capability qualifies, even with malformed device links.
#[test]
fn pci_device_needs_msix_interrupts() {
    let mut config = [0; 256];
    let first = 64;
    let second = 80;
    config[PCI_CAPABILITY_LIST] = first as u8;
    config[first + 1] = second as u8;
    config[second] = PCI_CAP_ID_MSIX;

    assert!(supports_msix(&config), "missed the second capability");

    config[second] = 0;
    config[second + 1] = first as u8;

    assert!(
        !supports_msix(&config),
        "accepted a cyclic list without MSI-X"
    );
}

/// Model the PCI driver links and single-device IOMMU group that the
/// Linux kernel publishes for an isolated GPU.
fn add_gpu(host: &Path, address: &str, group: u32) -> Result<std::path::PathBuf> {
    let pci = host.join("sys/bus/pci");
    let device = pci.join("devices").join(address);
    let driver = pci.join("drivers/vfio-pci");
    let group = host.join("sys/kernel/iommu_groups").join(group.to_string());
    let members = group.join("devices");
    fs::create_dir_all(&device)?;
    fs::create_dir_all(&driver)?;
    fs::create_dir_all(&members)?;

    let capability = 64;
    let mut config = [0; 256];
    config[PCI_CAPABILITY_LIST] = capability as u8;
    config[capability] = PCI_CAP_ID_MSIX;
    fs::write(device.join("config"), config)?;
    fs::write(device.join("vendor"), "0x10de\n")?;
    fs::write(device.join("class"), "0x030200\n")?;
    fs::write(device.join("reset"), "")?;
    symlink(&driver, device.join("driver"))?;
    symlink(&device, driver.join(address))?;
    symlink(&group, device.join("iommu_group"))?;
    symlink(&device, members.join(address))?;

    Ok(device)
}

/// Automatic discovery ignores other VFIO devices and remains safe on
/// ordinary workers without a loaded driver or VFIO character devices.
#[test]
fn firecracker_gpu_discovery_filters_the_driver_directory() -> Result<()> {
    let root = tempfile::tempdir()?;
    let host = root.path();
    assert!(
        bound_gpus(host)?.is_empty(),
        "absent driver exposed devices"
    );

    let gpu = "0000:01:00.0";
    add_gpu(host, gpu, 42)?;
    let unsupported = add_gpu(host, "0000:03:00.0", 44)?;
    fs::write(unsupported.join("vendor"), "0x1002\n")?;
    let network = add_gpu(host, "0000:02:00.0", 43)?;
    fs::write(network.join("class"), "0x020000\n")?;
    fs::write(host.join("sys/bus/pci/drivers/vfio-pci/bind"), "")?;

    assert_eq!(bound_gpus(host)?, [gpu]);
    assert!(
        isolated_gpu_group(&unsupported).is_err(),
        "accepted an unsupported GPU vendor"
    );
    assert!(
        discover_at(host, None, &HashSet::new()).is_empty(),
        "advertised a GPU without VFIO nodes"
    );

    Ok(())
}

/// Reject a rebound GPU or another PCI function sharing the GPU's DMA isolation.
#[test]
fn firecracker_gpu_requires_an_exclusive_vfio_group() -> Result<()> {
    let root = tempfile::tempdir()?;
    let device = add_gpu(root.path(), "0000:01:00.0", 42)?;
    let members = device.join("iommu_group/devices");

    assert_eq!(isolated_gpu_group(&device)?, 42);

    let sibling = members.join("0000:01:00.1");
    symlink("audio", &sibling)?;
    assert!(
        isolated_gpu_group(&device).is_err(),
        "shared group was accepted"
    );

    fs::remove_file(sibling)?;
    fs::remove_file(device.join("driver"))?;
    symlink("nvidia", device.join("driver"))?;
    assert!(
        isolated_gpu_group(&device).is_err(),
        "host GPU was accepted"
    );

    Ok(())
}

/// Exercise all discovery modes and the real jail setup without touching
/// host PCI devices. Private copies of /dev/null stand in for VFIO nodes.
#[cfg(feature = "firecracker-tests")]
#[test]
fn firecracker_gpu_discovery_and_jail_expose_only_selected_groups() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    let host = tempfile::tempdir_in("/var/tmp")?;
    let host = host.path();
    let first = "0000:01:00.0";
    let second = "0000:02:00.0";
    let second_device = add_gpu(host, second, 43)?;
    add_gpu(host, first, 42)?;

    let null = device_number(Path::new("/dev/null"))?;
    fs::create_dir_all(host.join("dev/vfio"))?;
    for name in ["vfio", "42", "43"] {
        grant_device(host, name, 0, null)?;
    }

    let owned = HashSet::new();
    assert_eq!(discover_at(host, None, &owned), [first, second]);
    assert_eq!(discover_at(host, Some(&[second.into()]), &owned), [second]);
    assert!(
        discover_at(host, Some(&[]), &owned).is_empty(),
        "empty list enabled GPU discovery"
    );
    assert!(
        discover_at(host, Some(&["0000:08:00.0".into()]), &owned).is_empty(),
        "a missing configured GPU enabled automatic discovery"
    );

    let uid = 3_000_000;
    let assigned = [format!("vfio:{second}")];
    let jail = tempfile::tempdir_in("/var/tmp")?;
    expose_devices(host, jail.path(), &assigned, uid)?;

    let devices = jail.path().join("dev/vfio");
    assert!(
        !devices.join("42").exists(),
        "jail exposes another VM's GPU"
    );
    for name in ["vfio", "43"] {
        let private = fs::symlink_metadata(devices.join(name))?;
        assert_eq!(private.rdev(), null);
        assert_eq!(private.uid(), uid);
        assert_eq!(private.mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(host.join("dev/vfio").join(name))?.uid(), 0);
    }

    let pci = jail.path().join("sys/bus/pci/devices");
    assert!(
        !pci.join(first).exists(),
        "jail exposes an unassigned PCI function"
    );
    assert_eq!(
        fs::read_link(pci.join(second).join("iommu_group"))?,
        Path::new("/sys/kernel/iommu_groups/43")
    );

    fs::remove_file(second_device.join("reset"))?;
    assert_eq!(discover_at(host, None, &owned), [first]);
    let retry = tempfile::tempdir_in("/var/tmp")?;
    assert!(
        expose_devices(host, retry.path(), &assigned, uid).is_err(),
        "a stale reservation bypassed the reset check at boot"
    );

    let unsafe_mode = host.join("sys/module/vfio/parameters");
    fs::create_dir_all(&unsafe_mode)?;
    fs::write(unsafe_mode.join("enable_unsafe_noiommu_mode"), "Y\n")?;
    assert!(
        discover_at(host, None, &owned).is_empty(),
        "unsafe VFIO mode was accepted"
    );

    Ok(())
}
