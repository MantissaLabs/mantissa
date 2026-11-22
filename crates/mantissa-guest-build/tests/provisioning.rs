#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use anyhow::Result;

/// Downloads one verified bundle and stages it as VMs come online, including on later setup runs.
#[test]
fn lima_stages_verified_release_when_vms_start_at_different_times() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let lima = directory.path().join("lima");
    let binaries = directory.path().join("bin");
    let checkout = directory.path().join("checkout");
    let media = directory.path().join("media");
    let records = directory.path().join("provisioned");
    let downloads = directory.path().join("downloads");
    let archive = directory.path().join("release.tar");
    let release_url = "https://releases.example.test/mantissa-lima-images.tar";

    fs::create_dir_all(lima.join("mantissa-1"))?;
    fs::create_dir(&binaries)?;
    fs::create_dir_all(checkout.join("guest"))?;
    fs::create_dir(&media)?;
    let command = binaries.join("limactl");
    fs::write(&command, include_bytes!("fixtures/limactl.sh"))?;
    fs::set_permissions(&command, fs::Permissions::from_mode(0o755))?;
    let curl = binaries.join("curl");
    fs::write(&curl, include_bytes!("fixtures/curl-release.sh"))?;
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o755))?;

    let release_files = [
        "SHA256SUMS",
        "busybox.oci.tar",
        "guest.oci.tar",
        "guest-verification-key.pem",
    ];
    for file in release_files {
        fs::write(media.join(file), b"release fixture")?;
    }
    let packaged = Command::new("tar")
        .arg("-cf")
        .arg(&archive)
        .arg("-C")
        .arg(&media)
        .args(release_files)
        .status()?;
    assert!(packaged.success(), "package the release fixture");
    let digest = mantissa_guest_build::sha256(&archive)?;
    fs::write(
        checkout.join("guest/lima-images.release"),
        format!("{digest} {release_url}\n"),
    )?;

    let setup = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../setup-dev-cluster.sh");
    let path = format!("{}:{}", binaries.display(), std::env::var("PATH")?);
    let setup_command = |first_vm_running: bool, cache: &Path| {
        let mut command = Command::new("bash");
        command
            .arg(&setup)
            .args(["-n", "2", "-r"])
            .arg(&checkout)
            .env_remove("MANTISSA_FIRECRACKER_MEDIA")
            .env("PATH", &path)
            .env("XDG_CACHE_HOME", cache)
            .env("LIMA_HOME", &lima)
            .env("MANTISSA_TEST_LIMA_DOWNLOADS", &downloads)
            .env("MANTISSA_TEST_LIMA_ARCHIVE", &archive)
            .env("MANTISSA_TEST_LIMA_RECORDS", &records)
            .env(
                "MANTISSA_TEST_FIRST_VM_RUNNING",
                if first_vm_running { "1" } else { "0" },
            );

        command
    };
    let first_files = records.with_file_name("provisioned-mantissa-1-files");
    let second_files = records.with_file_name("provisioned-mantissa-2-files");
    let cache = directory.path().join("cache");

    let stopped = setup_command(false, &cache).output()?;
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(
        !first_files.exists(),
        "setup attempted to provision a stopped VM"
    );
    assert_eq!(
        fs::read_to_string(&second_files)?
            .lines()
            .collect::<Vec<_>>(),
        release_files,
        "setup must stage the public release files on the running VM"
    );

    // Starting another VM must reuse the verified archive even if the download has changed.
    fs::write(&archive, b"unverified download")?;
    let running = setup_command(true, &cache).output()?;
    assert!(
        running.status.success(),
        "{}",
        String::from_utf8_lossy(&running.stderr)
    );
    let instructions = String::from_utf8_lossy(&running.stdout);
    assert!(
        instructions
            .lines()
            .any(|line| line.trim() == "sudo mantissa init --detach"),
        "setup must tell developers to start Mantissa with its default config"
    );

    assert_eq!(
        fs::read_to_string(first_files)?,
        fs::read_to_string(second_files)?,
        "the later VM must receive the same release files"
    );
    assert_eq!(
        fs::read_to_string(&downloads)?.lines().collect::<Vec<_>>(),
        [release_url],
        "all VMs and both setup runs must share one download"
    );

    let yaml = fs::read_to_string(records.with_file_name("provisioned-mantissa-2-config"))?;
    assert!(
        yaml.contains("  - guestPort: 6581\n    ignore: true"),
        "the registry must stay on the VM's loopback address"
    );

    let empty_cache = directory.path().join("empty-cache");
    let bad_download = setup_command(true, &empty_cache).output()?;
    assert!(!bad_download.status.success(), "reject a changed archive");
    assert!(
        String::from_utf8_lossy(&bad_download.stderr).contains("does not match the checksum"),
        "setup must report the failed archive verification"
    );

    let downloads_before_override = fs::read_to_string(&downloads)?;
    let local = setup_command(true, &empty_cache)
        .arg("-i")
        .arg(&media)
        .output()?;
    assert!(
        local.status.success(),
        "{}",
        String::from_utf8_lossy(&local.stderr)
    );
    assert_eq!(
        fs::read_to_string(downloads)?,
        downloads_before_override,
        "explicit offline media must bypass the download"
    );

    Ok(())
}
