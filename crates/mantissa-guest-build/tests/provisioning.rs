#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::Result;

const GUEST_FILES: [&str; 3] = [
    "guest.oci.tar",
    "guest-nvidia.oci.tar",
    "guest-verification-key.pem",
];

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

    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = format!("{}:{}", binaries.display(), std::env::var("PATH")?);
    let mut command = Command::new("bash");
    command
        .arg(repository.join("setup-dev-cluster.sh"))
        .args(["-n", "2", "-r"])
        .arg(checkout)
        .env_remove("MANTISSA_FIRECRACKER_MEDIA")
        .env("PATH", path)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("LIMA_HOME", root.join("lima"))
        .env(
            "MANTISSA_TEST_LIMA_SCRIPTS",
            repository.join("scripts/lima"),
        )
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

/// Include the source directory in each file so tests can tell which guest Lima installed.
fn write_media(directory: &Path, files: &[&str], checksums: &str) -> Result<()> {
    fs::create_dir_all(directory)?;

    let mut manifest = String::new();
    for file in files {
        let path = directory.join(file);
        fs::write(&path, format!("{file} from {}", directory.display()))?;
        let digest = mantissa_guest_build::sha256(&path)?;
        manifest.push_str(&format!("{digest}  {file}\n"));
    }

    fs::write(directory.join(checksums), manifest)?;
    Ok(())
}

/// Check that the VM received both the archive and the public key from the selected source.
fn assert_installed_guest(installed: &Path, source: &Path) -> Result<()> {
    for file in GUEST_FILES {
        assert_eq!(
            fs::read_to_string(installed.join(file))?,
            fs::read_to_string(source.join(file))?,
            "expected {file} from {} in {}",
            source.display(),
            installed.display()
        );
    }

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

    let first_vm = root.join("lima/mantissa-1/images");
    let second_vm = root.join("lima/mantissa-2/images");
    assert!(
        !first_vm.exists(),
        "setup attempted to provision a stopped VM"
    );
    assert_installed_guest(&second_vm, &release)?;

    fs::remove_dir_all(&release)?;
    let running = run_setup(setup.env("MANTISSA_TEST_FIRST_VM_RUNNING", "1"))?;

    assert_installed_guest(&first_vm, &second_vm)?;

    let url = "https://github.com/MantissaLabs/mantissa/releases/download/v1.2.3";
    assert_eq!(
        fs::read_to_string(root.join("downloads"))?
            .lines()
            .collect::<Vec<_>>(),
        [
            format!("{url}/guest.sha256"),
            format!("{url}/guest.oci.tar"),
            format!("{url}/guest-verification-key.pem"),
            format!("{url}/guest-nvidia.oci.tar"),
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

/// Upgrading a checkout must select the published guest even if an old archive is still present.
#[test]
fn lima_ignores_local_files_unless_requested() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let mut setup = setup_command(root)?;
    let local = root.join("checkout/.lima/firecracker-media");
    let release = root.join("release");
    write_media(&local, &GUEST_FILES, "SHA256SUMS")?;
    write_media(&release, &GUEST_FILES, "guest.sha256")?;

    run_setup(&mut setup)?;

    assert_installed_guest(&root.join("lima/mantissa-1/images"), &release)
}

/// The service example must return to Docker Hub when the next setup omits BusyBox.
#[test]
fn lima_removes_stale_busybox_from_existing_vms() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let mut setup = setup_command(root)?;
    let offline = root.join("offline");
    let guest_only = root.join("guest-only");
    let installed = root.join("lima/mantissa-1/images");
    let busybox = installed.join("busybox.oci.tar");

    let files = [
        "guest.oci.tar",
        "guest-nvidia.oci.tar",
        "guest-verification-key.pem",
        "busybox.oci.tar",
    ];
    write_media(&offline, &files, "SHA256SUMS")?;
    write_media(&guest_only, &GUEST_FILES, "SHA256SUMS")?;

    run_setup(setup.env("MANTISSA_FIRECRACKER_MEDIA", &offline))?;

    assert_installed_guest(&installed, &offline)?;
    assert!(
        busybox.is_file(),
        "the offline VM needs a local BusyBox image"
    );

    run_setup(setup.arg("-i").arg(&guest_only))?;

    assert_installed_guest(&installed, &guest_only)?;
    assert!(
        !busybox.exists(),
        "the seed script would still use the old BusyBox archive"
    );
    assert!(
        !root.join("downloads").exists(),
        "local files must bypass GitHub"
    );

    Ok(())
}

/// CPU-only release media must not accidentally reuse a previous NVIDIA archive.
#[test]
fn lima_removes_the_companion_when_switching_to_a_standard_only_guest() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let mut setup = setup_command(root)?;
    let paired = root.join("paired");
    let standard = root.join("standard");
    let installed = root.join("lima/mantissa-1/images");
    write_media(&paired, &GUEST_FILES, "SHA256SUMS")?;
    write_media(
        &standard,
        &["guest.oci.tar", "guest-verification-key.pem"],
        "SHA256SUMS",
    )?;

    run_setup(setup.env("MANTISSA_FIRECRACKER_MEDIA", &paired))?;
    assert_installed_guest(&installed, &paired)?;

    run_setup(setup.arg("-i").arg(&standard))?;
    assert!(installed.join("guest.oci.tar").is_file());
    assert!(!installed.join("guest-nvidia.oci.tar").exists());

    Ok(())
}
