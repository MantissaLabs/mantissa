#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::Result;

const GUEST_FILES: [&str; 2] = ["guest.oci.tar", "guest-verification-key.pem"];

/// Prepare the cluster setup command with a temporary checkout and local substitutes
/// for GitHub Releases and Lima so the tests can inspect each VM's files.
fn setup_command(root: &Path) -> Result<Command> {
    let binaries = root.join("bin");
    let checkout = root.join("checkout");
    fs::create_dir(&binaries)?;
    fs::create_dir_all(checkout.join("guest"))?;
    fs::write(
        checkout.join("guest/release.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": "1.2.3",
            "kernel": {
                "version": "6.18.0"
            }
        }))?,
    )?;

    for (name, script) in [
        ("limactl", include_str!("fixtures/limactl.sh")),
        ("curl", include_str!("fixtures/curl-release.sh")),
    ] {
        let command = binaries.join(name);
        fs::write(&command, script)?;
        fs::set_permissions(&command, fs::Permissions::from_mode(0o755))?;
    }

    let setup = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../setup-dev-cluster.sh");
    let path = format!("{}:{}", binaries.display(), std::env::var("PATH")?);
    let mut command = Command::new("bash");
    command
        .arg(setup)
        .args(["-n", "2", "-r"])
        .arg(checkout)
        .env_remove("MANTISSA_FIRECRACKER_MEDIA")
        .env("PATH", path)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("LIMA_HOME", root.join("lima"))
        .env("MANTISSA_TEST_LIMA_DOWNLOADS", root.join("downloads"))
        .env("MANTISSA_TEST_LIMA_MEDIA", root.join("release"))
        .env("MANTISSA_TEST_LIMA_RECORDS", root.join("provisioned"))
        .env("MANTISSA_TEST_FIRST_VM_RUNNING", "1");

    Ok(command)
}

/// Report the setup script's error before checking what it installed on each VM.
fn run_setup(command: &mut Command) -> Result<Output> {
    let result = command.output()?;
    assert!(
        result.status.success(),
        "Lima setup failed with {}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );

    Ok(result)
}

/// Write distinct file contents so substituting the archive for the key fails verification.
fn write_media(directory: &Path, files: &[&str], checksums: &str) -> Result<()> {
    fs::create_dir_all(directory)?;

    let mut manifest = String::new();
    for file in files {
        let path = directory.join(file);
        fs::write(&path, file)?;
        let digest = mantissa_guest_build::sha256(&path)?;
        manifest.push_str(&format!("{digest}  {file}\n"));
    }

    fs::write(directory.join(checksums), manifest)?;
    Ok(())
}

/// A VM that starts later must receive the same guest even if GitHub is unreachable.
#[test]
fn lima_reuses_the_verified_guest_across_vms_and_setup_runs() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let mut setup = setup_command(root)?;
    let release = root.join("release");
    write_media(&release, &GUEST_FILES, "guest.sha256")?;
    fs::create_dir_all(root.join("lima/mantissa-1"))?;

    run_setup(setup.env("MANTISSA_TEST_FIRST_VM_RUNNING", "0"))?;

    let first_files = root.join("provisioned-mantissa-1-files");
    let second_files = root.join("provisioned-mantissa-2-files");
    assert!(
        !first_files.exists(),
        "setup attempted to provision a stopped VM"
    );
    assert_eq!(
        fs::read_to_string(&second_files)?
            .lines()
            .collect::<Vec<_>>(),
        ["SHA256SUMS", "guest.oci.tar", "guest-verification-key.pem"],
        "setup must stage the signed guest and its key for release testing"
    );

    fs::remove_dir_all(&release)?;
    let running = run_setup(setup.env("MANTISSA_TEST_FIRST_VM_RUNNING", "1"))?;

    assert_eq!(
        fs::read_to_string(first_files)?,
        fs::read_to_string(second_files)?,
        "the later VM must receive the same release files"
    );

    let url = "https://github.com/MantissaLabs/mantissa/releases/download/v1.2.3";
    assert_eq!(
        fs::read_to_string(root.join("downloads"))?
            .lines()
            .collect::<Vec<_>>(),
        [
            format!("{url}/guest.sha256"),
            format!("{url}/guest.oci.tar"),
            format!("{url}/guest-verification-key.pem"),
        ],
        "all VMs and both setup runs must share one download of each asset"
    );

    let instructions = String::from_utf8_lossy(&running.stdout);
    assert!(instructions.contains("./scripts/run-firecracker-tests.sh --release-guest"));
    assert!(
        instructions
            .lines()
            .any(|line| line.trim() == "sudo mantissa init --detach"),
        "setup must tell developers to start Mantissa with its default config"
    );

    let yaml = fs::read_to_string(root.join("provisioned-mantissa-2-config"))?;
    assert!(
        yaml.contains("  - guestPort: 6581\n    ignore: true"),
        "the registry must stay on the VM's loopback address"
    );

    Ok(())
}

/// A damaged download must never be copied to a VM or reused on the next attempt.
#[test]
fn lima_checks_the_archive_and_key_before_caching_them() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let mut setup = setup_command(root)?;
    let release = root.join("release");

    for file in GUEST_FILES {
        write_media(&release, &GUEST_FILES, "guest.sha256")?;
        fs::write(release.join(file), "unexpected content")?;

        let result = setup.output()?;
        assert!(!result.status.success(), "accepted a damaged {file}");
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains(&format!("{file} does not match the checksum")),
            "setup must identify the damaged {file}"
        );
        assert!(
            !root.join("lima").exists(),
            "started a VM with a damaged {file}"
        );
    }

    Ok(())
}

/// Guest development must work before the matching release is available to Lima.
#[test]
fn lima_offers_local_guest_tests_without_a_release() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let result = run_setup(&mut setup_command(root)?)?;

    assert!(String::from_utf8_lossy(&result.stderr).contains("Guest v1.2.3 is unavailable"));
    assert!(root.join("provisioned-mantissa-1-configured").exists());

    let instructions = String::from_utf8_lossy(&result.stdout);
    assert!(
        instructions
            .lines()
            .any(|line| line.trim() == "./scripts/run-firecracker-tests.sh"),
        "the default suite must be available without a guest archive"
    );
    assert!(!instructions.contains("--release-guest"));
    assert!(!instructions.contains("seed-firecracker-example.sh"));

    Ok(())
}

/// Developers can keep an offline guest and BusyBox in the checkout or select another guest.
#[test]
fn lima_finds_local_files_without_a_flag_and_respects_an_explicit_directory() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let mut setup = setup_command(root)?;
    let local = root.join("checkout/.lima/firecracker-media");
    let files = [
        "guest.oci.tar",
        "guest-verification-key.pem",
        "busybox.oci.tar",
    ];
    write_media(&local, &files, "SHA256SUMS")?;

    run_setup(&mut setup)?;

    let staged = root.join("provisioned-mantissa-1-files");
    assert!(fs::read_to_string(&staged)?.contains("busybox.oci.tar"));

    let explicit = root.join("explicit");
    write_media(&explicit, &GUEST_FILES, "SHA256SUMS")?;
    run_setup(setup.arg("-i").arg(explicit))?;

    assert!(!fs::read_to_string(staged)?.contains("busybox.oci.tar"));
    assert!(
        !root.join("downloads").exists(),
        "local files must bypass GitHub"
    );

    Ok(())
}
