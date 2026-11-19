#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Runs provisioning without a VM so private state and renewal failures stay covered
/// locally.
fn prepare(state: &Path) -> Output {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install-dev-registry.sh");

    Command::new("bash")
        .arg(script)
        .arg("prepare")
        .arg(state)
        .output()
        .unwrap()
}

/// Compares hashes rather than printing private key or account contents in assertion
/// diagnostics.
fn identities(directory: &Path) -> BTreeMap<PathBuf, String> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert_eq!(entry.metadata().unwrap().permissions().mode() & 0o077, 0);

            (
                entry.file_name().into(),
                mantissa_guest_build::sha256(&entry.path()).unwrap(),
            )
        })
        .collect()
}

/// Rerunning setup keeps the CA and signer trusted by already published bundles.
#[test]
fn registry_provisioning_keeps_private_state_and_refuses_incomplete_state() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let output = prepare(&state);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let original = identities(&state);

    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(prepare(&state).status.success());
    assert_eq!(identities(&state), original);

    // Reproduce the explicit curve parameters that some host OpenSSL versions
    // put in the saved signer. Setup should keep the key and repair its encoding.
    let signing_key = state.join("boot-signing-key.der");
    let explicit_key = directory.path().join("explicit-signing.pem");
    let output = Command::new("openssl")
        .args(["ec", "-inform", "DER", "-in"])
        .arg(&signing_key)
        .args(["-param_enc", "explicit", "-out"])
        .arg(&explicit_key)
        .output()
        .unwrap();
    assert!(output.status.success(), "encode explicit P-256 parameters");

    let output = Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt", "-in"])
        .arg(&explicit_key)
        .args(["-outform", "DER", "-out"])
        .arg(&signing_key)
        .output()
        .unwrap();
    assert!(output.status.success(), "save the explicit signing key");
    assert_ne!(identities(&state), original);

    let output = prepare(&state);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(identities(&state), original);

    fs::remove_file(state.join("ready")).unwrap();
    let output = prepare(&state);

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Incomplete registry state"));
}

/// Lima shares the checkout with every VM, so credentials must be stored elsewhere.
#[test]
fn registry_provisioning_rejects_shared_checkout_state() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let shared = tempfile::tempdir_in(checkout.join("target")).unwrap();
    let output = prepare(&shared.path().join("state"));

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("outside the shared checkout"));
    assert!(!shared.path().join("state").exists());
}

/// An expired saved certificate must require renewal instead of silently being reused.
#[test]
fn registry_provisioning_rejects_expired_certificates() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    assert!(prepare(&state).status.success());

    let expired = state.join("expired.crt");
    fs::write(state.join("index.txt"), b"").unwrap();
    fs::write(state.join("serial"), b"01\n").unwrap();
    fs::write(
        state.join("ca.cnf"),
        r"[ca]
default_ca = test
[test]
database = index.txt
new_certs_dir = .
certificate = ca.crt
private_key = ca.key
serial = serial
default_md = sha256
policy = policy
[policy]
commonName = supplied
",
    )
    .unwrap();
    let request = Command::new("openssl")
        .current_dir(&state)
        .args([
            "req",
            "-new",
            "-key",
            "server.key",
            "-subj",
            "/CN=lima-mantissa-1.internal",
            "-out",
            "expired.csr",
        ])
        .output()
        .unwrap();
    assert!(
        request.status.success(),
        "{}",
        String::from_utf8_lossy(&request.stderr)
    );

    // Fixed historical dates keep the expiry check deterministic across test runs.
    let output = Command::new("openssl")
        .current_dir(&state)
        .args([
            "ca",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-startdate",
            "20190101000000Z",
            "-enddate",
            "20200101000000Z",
            "-in",
            "expired.csr",
            "-out",
            "expired.crt",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::rename(expired, state.join("server.crt")).unwrap();

    let output = prepare(&state);

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("expired"));
}

/// A new client must receive trust while the registry VM is stopped, and existing VMs
/// must be provisioned too.
#[test]
fn lima_provisioning_handles_stopped_registry_and_existing_instances() {
    let directory = tempfile::tempdir().unwrap();
    let lima = directory.path().join("lima");
    let binaries = directory.path().join("bin");
    let files = directory.path().join("received-files");
    let state = directory.path().join("registry-state");
    fs::create_dir_all(lima.join("mantissa-1")).unwrap();
    fs::create_dir_all(&binaries).unwrap();
    let command = binaries.join("limactl");
    fs::write(&command, include_bytes!("fixtures/limactl.sh")).unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let executable_path = format!("{}:{}", binaries.display(), std::env::var("PATH").unwrap());
    let run = |registry_running: bool| {
        Command::new("bash")
            .arg(checkout.join("setup-dev-cluster.sh"))
            .args(["-n", "2", "-r"])
            .arg(&checkout)
            .env("PATH", &executable_path)
            .env("LIMA_HOME", &lima)
            .env("MANTISSA_DEV_REGISTRY_STATE", &state)
            .env("MANTISSA_TEST_REGISTRY_FILES", &files)
            .env(
                "MANTISSA_TEST_REGISTRY_RUNNING",
                if registry_running { "1" } else { "0" },
            )
            .output()
            .unwrap()
    };

    let stopped = run(false);

    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(
        String::from_utf8_lossy(&stopped.stdout)
            .contains("Registry provisioning deferred for stopped VM mantissa-1")
    );
    assert_eq!(
        fs::read_to_string(files.with_file_name("received-files-mantissa-2-mode"))
            .unwrap()
            .trim(),
        "client"
    );
    let received = fs::read_to_string(files.with_file_name("received-files-mantissa-2")).unwrap();
    assert_eq!(
        received.lines().collect::<Vec<_>>(),
        ["ca.crt", "boot-signing-key.der", "boot-signing-key.pub"]
    );
    let original = identities(&state);

    let existing = run(true);

    assert!(
        existing.status.success(),
        "{}",
        String::from_utf8_lossy(&existing.stderr)
    );
    assert!(String::from_utf8_lossy(&existing.stdout).contains("created 0, already present 2"));
    assert_eq!(identities(&state), original);
    assert_eq!(
        fs::read_to_string(files.with_file_name("received-files-mantissa-1-mode"))
            .unwrap()
            .trim(),
        "server"
    );
    let received = fs::read_to_string(files.with_file_name("received-files-mantissa-1")).unwrap();
    assert_eq!(
        received.lines().collect::<Vec<_>>(),
        [
            "ca.crt",
            "boot-signing-key.der",
            "boot-signing-key.pub",
            "server.crt",
            "server.key",
        ]
    );

    fs::remove_dir(lima.join("mantissa-1")).unwrap();
    let created = run(true);

    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let registry_config =
        fs::read_to_string(files.with_file_name("received-files-mantissa-1-config")).unwrap();
    let worker_config =
        fs::read_to_string(files.with_file_name("received-files-mantissa-2-config")).unwrap();
    assert!(
        registry_config.contains(concat!(
            "portForwards:\n",
            "  - guestPort: 5000\n",
            "    guestIP: \"0.0.0.0\"\n",
            "    guestIPMustBeZero: false\n",
            "    ignore: true\n",
        )),
        "the registry VM must keep port 5000 inside Lima"
    );
    assert!(
        !worker_config.contains("guestPort: 5000"),
        "the registry port rule belongs on mantissa-1"
    );
}
