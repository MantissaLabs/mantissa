use super::*;

// Ext4 places its superblock 1024 bytes into the disk. XFS places it at byte zero.
// Field positions below are relative to the start of each filesystem's superblock.
const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
const EXT4_MAGIC_FIELD: std::ops::Range<usize> = 56..58;
const EXT4_UUID_FIELD: std::ops::Range<usize> = 104..120;
const EXT4_MAGIC: u16 = 0xef53;
const XFS_MAGIC_FIELD: std::ops::Range<usize> = 0..4;
const XFS_UUID_FIELD: std::ops::Range<usize> = 32..48;

/// Device identity checks reject the wrong filesystem before mount could interpret its
/// contents.
#[test]
fn superblock_identity_requires_the_expected_filesystem() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("disk");
    let identity = uuid::Uuid::parse_str("12345678-1234-1234-1234-123456789abc").unwrap();
    let mut ext4 = vec![0; 4096];
    let superblock = &mut ext4[EXT4_SUPERBLOCK_OFFSET..];
    superblock[EXT4_MAGIC_FIELD].copy_from_slice(&EXT4_MAGIC.to_le_bytes());
    superblock[EXT4_UUID_FIELD].copy_from_slice(identity.as_bytes());
    fs::write(&path, ext4).unwrap();

    assert_eq!(
        filesystem_uuid(&path, Filesystem::Ext4).unwrap(),
        Some(identity)
    );
    assert_eq!(
        filesystem_uuid(&path, Filesystem::Xfs).unwrap(),
        None,
        "ext4 data must not be accepted as XFS"
    );

    let mut xfs = vec![0; 4096];
    xfs[XFS_MAGIC_FIELD].copy_from_slice(b"XFSB");
    xfs[XFS_UUID_FIELD].copy_from_slice(identity.as_bytes());
    fs::write(&path, xfs).unwrap();

    assert_eq!(
        filesystem_uuid(&path, Filesystem::Xfs).unwrap(),
        Some(identity)
    );
    assert_eq!(
        filesystem_uuid(&path, Filesystem::Ext4).unwrap(),
        None,
        "XFS data must not be accepted as ext4"
    );
}

/// Mount retries compare decoded paths and privilege flags rather than merely finding a
/// mountpoint.
#[test]
fn mount_identity_decodes_paths_and_requires_all_restrictions() {
    let path = unescape(r"/workload/with\040space\134name").unwrap();
    let mount = Mount {
        target: path.clone(),
        device: "254:16".into(),
        filesystem: "ext4".into(),
        options: "ro,nosuid,nodev,relatime".into(),
    };

    assert_eq!(path, "/workload/with space\\name");
    assert!(unescape(r"/workload/bad\4").is_err());
    assert!(unescape(r"/workload/bad\999").is_err());

    let expected = MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV;

    verify_options(&mount, expected).expect("identical mount restrictions must allow a retry");
    assert!(
        verify_options(&mount, expected & !MsFlags::MS_RDONLY).is_err(),
        "read-only mount cannot satisfy a writable request"
    );
    assert!(
        verify_options(&mount, expected | MsFlags::MS_NOEXEC).is_err(),
        "mount without noexec cannot satisfy a noexec request"
    );
}

/// A mixed guest exposes compute nodes for its assigned cards. Display
/// outputs, control files and unrelated PCI devices cannot count as cards.
#[test]
fn gpu_nodes_follow_the_drivers_and_reserved_count() -> Result<()> {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir()?;
    let pci = root.path().join("pci");
    let nvidia = pci.join("0000:00:01.0");
    let amd = pci.join("0000:00:02.0");
    let network = pci.join("0000:00:03.0");
    fs::create_dir_all(&nvidia)?;
    fs::create_dir_all(amd.join("drm/renderD128"))?;
    fs::create_dir_all(amd.join("drm/card0"))?;
    fs::create_dir_all(&network)?;
    fs::write(nvidia.join("class"), "0x030200")?;
    fs::write(amd.join("class"), "0x030000")?;
    fs::write(network.join("class"), "0x020000")?;
    symlink("nvidia", nvidia.join("driver"))?;
    symlink("amdgpu", amd.join("driver"))?;

    let dev = root.path().join("dev");
    fs::create_dir(&dev)?;
    for name in [
        "nvidia0",
        "nvidiactl",
        "nvidia-uvm",
        "nvidia-modeset",
        "kfd",
    ] {
        fs::write(dev.join(name), [])?;
    }

    let mut nodes = gpu_device_names(&pci, &dev, 2)?;
    nodes.sort();
    assert_eq!(
        nodes,
        [
            "dri/renderD128",
            "kfd",
            "nvidia-uvm",
            "nvidia0",
            "nvidiactl"
        ]
    );
    assert!(
        gpu_device_names(&pci, &dev, 1).is_err(),
        "accepted an extra GPU"
    );

    fs::remove_file(dev.join("nvidia0"))?;
    assert!(
        gpu_device_names(&pci, &dev, 2).is_err(),
        "accepted a missing NVIDIA card"
    );

    fs::remove_file(amd.join("driver"))?;
    let error = gpu_device_names(&pci, &dev, 2).expect_err("accepted an unbound GPU");
    assert!(error.to_string().contains("no guest driver"), "{error}");

    Ok(())
}
