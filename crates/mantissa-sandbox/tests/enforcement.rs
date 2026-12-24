#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use mantissa::runtime::oci::docker::DockerRuntimeBackend;
use mantissa::runtime::types::{
    RuntimeBackend, RuntimeCreateRequest, RuntimeExecInput, RuntimeExecOptions, RuntimeLogStream,
    RuntimeLogsOptions, RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode,
    RuntimeSandboxPathRule, RuntimeSandboxPolicy,
};
use mantissa::workload::model::IsolationMode;
use mantissa_sandbox_policy::MANTISSA_SANDBOX_POLICY_ENV_VAR;

const HELPER: &str = env!("CARGO_BIN_EXE_mantissa-sandbox-init");

/// Owns executable and data fixtures so tests can distinguish policy denials from Unix permissions.
struct Fixture {
    directory: tempfile::TempDir,
    root: PathBuf,
    image: Option<String>,
    containers: Vec<String>,
}

impl Fixture {
    /// Builds a small standalone workload that tests actual file and socket operations.
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("rootfs");
        for path in ["app", "workspace", "readonly", "private"] {
            std::fs::create_dir_all(root.join(path)).unwrap();
        }
        std::fs::write(root.join("readonly/input"), "readable").unwrap();
        std::fs::write(root.join("private/secret"), "private").unwrap();
        std::fs::write(root.join("app/neighbor"), "private").unwrap();
        std::os::unix::fs::symlink(root.join("private/secret"), root.join("workspace/link"))
            .unwrap();

        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/probe.rs");
        let output = Command::new("rustc")
            .args(["--edition=2024", "-o"])
            .arg(root.join("app/program"))
            .arg(source)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::os::unix::fs::symlink("program", root.join("app/probe")).unwrap();

        Self {
            directory,
            root,
            image: None,
            containers: Vec::new(),
        }
    }

    /// Grants data explicitly while keeping executable siblings and private files outside the policy.
    fn policy(root: &Path, network: RuntimeSandboxNetworkMode) -> RuntimeSandboxPolicy {
        RuntimeSandboxPolicy {
            working_directory: Some(root.join("workspace")),
            filesystem: vec![
                RuntimeSandboxPathRule::directory(
                    root.join("workspace"),
                    RuntimeSandboxAccessMode::ReadWrite,
                ),
                RuntimeSandboxPathRule::directory(
                    root.join("readonly"),
                    RuntimeSandboxAccessMode::Read,
                ),
            ],
            network,
        }
    }

    /// Runs the production helper directly, including its check-only entry point.
    fn run_helper(
        &self,
        policy: &RuntimeSandboxPolicy,
        network: &str,
        check: bool,
        mode: &str,
    ) -> Output {
        let mut command = Command::new(HELPER);
        if check {
            command.arg("--check");
        }
        command
            .arg(self.root.join("app/probe"))
            .arg(&self.root)
            .args([network, mode])
            .env(
                MANTISSA_SANDBOX_POLICY_ENV_VAR,
                policy.encode_env_value().unwrap(),
            )
            .output()
            .unwrap()
    }

    /// Packages host-compatible loader files into a disposable image without weakening Docker security.
    fn build_image(&mut self) {
        docker(&["image", "inspect", "busybox:1.37.0"]);
        for binary in [Path::new(HELPER), &self.root.join("app/program")] {
            let output = Command::new("ldd").arg(binary).output().unwrap();
            assert!(output.status.success(), "ldd failed");
            for path in String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .filter(|word| word.starts_with('/'))
            {
                let destination = self.root.join(path.trim_start_matches('/'));
                std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
                std::fs::copy(path, destination).unwrap();
            }
        }

        for (path, contents) in [
            ("etc/ssl/openssl.cnf", "test OpenSSL configuration"),
            ("etc/mantissa-test-secret", "private"),
            ("etc/ssl/mantissa-test-secret", "private"),
            ("usr/share/mantissa-test-secret", "private"),
        ] {
            let destination = self.root.join(path);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::write(destination, contents).unwrap();
        }

        std::fs::remove_file(self.root.join("workspace/link")).unwrap();
        std::os::unix::fs::symlink("/private/secret", self.root.join("workspace/link")).unwrap();
        std::fs::write(
            self.directory.path().join("Dockerfile"),
            "FROM busybox:1.37.0
ENV NVIDIA_VISIBLE_DEVICES=all NVIDIA_DRIVER_CAPABILITIES=all NVIDIA_IMEX_CHANNELS=1
HEALTHCHECK CMD true
COPY rootfs/ /
WORKDIR /
",
        )
        .unwrap();

        let image = format!(
            "mantissa-sandbox-test:{}",
            self.directory
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .trim_start_matches('.')
        );
        self.image = Some(image.clone());
        docker(&[
            "build",
            "--pull=false",
            "--tag",
            &image,
            self.directory.path().to_str().unwrap(),
        ]);
    }

    /// Run the helper against the fixture image without exposing host GPUs,
    /// even when Docker uses the NVIDIA runtime by default.
    fn helper_container(&self, policy: &RuntimeSandboxPolicy, options: &[&str]) -> Command {
        let encoded = policy.encode_env_value().unwrap();
        let mut command = Command::new("docker");
        command
            .args([
                "run",
                "--rm",
                "--network=none",
                "--env",
                "NVIDIA_VISIBLE_DEVICES=void",
                "--env",
                "NVIDIA_IMEX_CHANNELS",
                "--volume",
                &format!("{HELPER}:/mantissa-sandbox-init:ro"),
                "--env",
                &format!("{MANTISSA_SANDBOX_POLICY_ENV_VAR}={encoded}"),
            ])
            .args(options)
            .arg(self.image.as_ref().unwrap());

        command
    }
}

impl Drop for Fixture {
    /// Removes only this test's containers and image, including after an assertion fails.
    fn drop(&mut self) {
        for container in &self.containers {
            let _ = Command::new("docker")
                .args(["rm", "--force", container])
                .output();
        }
        if let Some(image) = &self.image {
            let _ = Command::new("docker")
                .args(["image", "rm", "--force", image])
                .output();
        }
    }
}

/// Keeps Docker command failures attached to the assertion that created the fixture.
fn docker(args: &[&str]) -> Output {
    let output = Command::new("docker").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Checks the real kernel boundary, including child processes, symlinks, and UDP restrictions.
#[test]
fn helper_enforces_filesystem_and_network_policy() {
    let support = nono::Sandbox::support_info();
    if !support.is_supported {
        eprintln!("skipping kernel enforcement test: {}", support.details);
        return;
    }

    let fixture = Fixture::new();
    if !nono::Sandbox::detect_abi().unwrap().has_truncate() {
        let policy = Fixture::policy(&fixture.root, RuntimeSandboxNetworkMode::Blocked);
        let rejected = fixture.run_helper(&policy, "blocked", true, "mark");
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("requires Landlock ABI V3"));
        assert!(!fixture.root.join("workspace/check-executed").exists());
        return;
    }

    for (network, name) in [
        (RuntimeSandboxNetworkMode::AllowAll, "allow_all"),
        (RuntimeSandboxNetworkMode::Blocked, "blocked"),
    ] {
        let policy = Fixture::policy(&fixture.root, network);
        let checked = fixture.run_helper(&policy, name, true, "mark");
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
        assert!(!fixture.root.join("workspace/check-executed").exists());

        let output = fixture.run_helper(&policy, name, false, "");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("SANDBOX_OK"));
    }

    let policy = Fixture::policy(&fixture.root, RuntimeSandboxNetworkMode::Blocked);
    let by_name = Command::new(HELPER)
        .args(["probe", fixture.root.to_str().unwrap(), "blocked"])
        .env("PATH", fixture.root.join("app"))
        .env("EXPECTED_ARG0", "probe")
        .env(
            MANTISSA_SANDBOX_POLICY_ENV_VAR,
            policy.encode_env_value().unwrap(),
        )
        .output()
        .unwrap();
    assert!(
        by_name.status.success(),
        "{}",
        String::from_utf8_lossy(&by_name.stderr)
    );

    let mut policy = Fixture::policy(&fixture.root, RuntimeSandboxNetworkMode::Blocked);
    policy.working_directory = Some(fixture.root.join("private"));
    let rejected = fixture.run_helper(&policy, "blocked", true, "mark");
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("working directory is not readable")
    );
    assert!(!fixture.root.join("workspace/check-executed").exists());
}

/// Verify that a sandbox terminal preserves control bytes, applies resizes in
/// order and delivers a partial line exactly once on explicit EOF.
async fn check_terminal(backend: &DockerRuntimeBackend, id: &str) {
    // These leading bytes resemble a Docker stream header to Bollard.
    let script = r#"
        stty -echo
        printf '\000\001\002size '
        stty size
        read -r line
        echo "read $line"
        stty size
        test "$PWD" = /workspace || exit 2
        cat /private/secret 2>/dev/null && exit 3
        cat
        echo '-done'
    "#;
    let options = RuntimeExecOptions {
        command: vec!["/bin/sh".into(), "-c".into(), script.into()],
        interrupt_on_disconnect: true,
        tty: true,
        tty_width: Some(100),
        tty_height: Some(32),
        ..Default::default()
    };
    let (input, input_rx) = tokio::sync::mpsc::channel(2);
    let (output, mut frames) = tokio::sync::mpsc::channel(1);

    let exec = backend.exec_instance_stream(id, &options, output, input_rx);
    let interact = async move {
        let mut console = Vec::new();
        let mut writer = Some(input);
        while let Some(frame) = frames.recv().await {
            assert_eq!(frame.stream, RuntimeLogStream::Console);
            console.extend(frame.message);

            if console.contains(&b'\n')
                && let Some(input) = writer.take()
            {
                input
                    .send(RuntimeExecInput::Resize {
                        width: 120,
                        height: 40,
                    })
                    .await
                    .unwrap();

                for bytes in ["hel", "lo\n", "second\n", "partial"] {
                    input
                        .send(RuntimeExecInput::Data(bytes.as_bytes().to_vec()))
                        .await
                        .unwrap();
                }
            }
        }

        String::from_utf8(console).unwrap()
    };

    let (result, console) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(exec, interact)
    })
    .await
    .expect("Docker terminal did not finish after stdin closed");

    assert_eq!(result.unwrap().exit_code, Some(0), "{console:?}");
    let output = console
        .strip_prefix("\0\x01\x02")
        .expect("preserve control bytes at the start of terminal output");
    assert_eq!(
        output,
        "size 32 100\r\nread hello\r\n40 120\r\nsecond\r\npartial-done\r\n"
    );
}

/// Verifies create, later exec, and a fresh backend against persisted container policy.
#[tokio::test]
#[ignore = "requires Docker, busybox:1.37.0, and Linux Landlock"]
async fn docker_enforces_policy_after_backend_restart() {
    let mut fixture = Fixture::new();
    fixture.build_image();
    let image = fixture.image.clone().unwrap();

    for (network, name) in [
        (RuntimeSandboxNetworkMode::AllowAll, "allow_all"),
        (RuntimeSandboxNetworkMode::Blocked, "blocked"),
    ] {
        let backend = DockerRuntimeBackend::new().await.unwrap();
        let request = RuntimeCreateRequest {
            name: format!(
                "mantissa-enforcement-{name}-{}",
                fixture
                    .directory
                    .path()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
            ),
            image: image.clone().into(),
            isolation_mode: IsolationMode::Sandboxed,
            sandbox_policy: Some(Fixture::policy(Path::new("/"), network)),
            env_vars: Some(
                vec![
                    "NVIDIA_VISIBLE_DEVICES=all".into(),
                    "NVIDIA_VISIBLE_DEVICES=0".into(),
                    "NVIDIA_MIG_MONITOR_DEVICES=all".into(),
                    "CUDA_VISIBLE_DEVICES=0".into(),
                ]
                .into(),
            ),
            command: Some(vec![
                "/app/probe".to_string(),
                "/".to_string(),
                name.to_string(),
                "hold".to_string(),
            ]),
            attachments: ["workspace", "readonly"]
                .into_iter()
                .map(|name| mantissa::runtime::records::RuntimeAttachment {
                    id: Default::default(),
                    source: mantissa::runtime::records::RuntimeAttachmentSource::HostPath(
                        fixture.root.join(name),
                    ),
                    target: PathBuf::from(format!("/{name}")),
                    read_only: false,
                })
                .collect(),
            ..Default::default()
        };
        let id = backend.create_instance(request).await.unwrap();
        fixture.containers.push(id.clone());

        backend.prepare_instance(&id).await.unwrap();
        backend.start_instance(&id).await.unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let options = RuntimeLogsOptions {
            follow: true,
            ..Default::default()
        };
        let mut logs = Box::pin(backend.stream_instance_logs(&id, &options, tx));
        tokio::time::timeout(Duration::from_secs(10), async {
            // Wait for the workload's assertions before testing later exec commands.
            loop {
                tokio::select! {
                    biased;
                    frame = rx.recv() => {
                        let frame = frame.expect("probe log stream closed before success");
                        if String::from_utf8_lossy(&frame.message).contains("SANDBOX_OK") {
                            break;
                        }
                    }
                    result = &mut logs => { result.unwrap(); panic!("probe did not report success"); }
                }
            }
        }).await.unwrap();
        drop(logs);
        drop(backend);

        let backend = DockerRuntimeBackend::new().await.unwrap();
        let command = vec!["/app/probe".to_string(), "/".to_string(), name.to_string()];
        assert_eq!(
            backend
                .exec_instance(&id, &command, Some(Duration::from_secs(10)))
                .await
                .unwrap()
                .exit_code,
            Some(0)
        );
        let shell = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "if cat /private/secret >/dev/null 2>&1; then exit 1; fi; echo ok >/workspace/shell-output".to_string(),
        ];
        assert_eq!(
            backend
                .exec_instance(&id, &shell, Some(Duration::from_secs(10)))
                .await
                .unwrap()
                .exit_code,
            Some(0)
        );
        check_terminal(&backend, &id).await;
        backend.remove_instance(&id, true, false).await.unwrap();
    }

    let seccomp = fixture.directory.path().join("deny-landlock.json");
    std::fs::write(&seccomp, r#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["landlock_create_ruleset"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}"#).unwrap();
    let policy = Fixture::policy(Path::new("/"), RuntimeSandboxNetworkMode::Blocked);
    let options = [
        "--security-opt",
        &format!("seccomp={}", seccomp.display()),
        "--entrypoint",
        "/mantissa-sandbox-init",
    ];
    let output = fixture
        .helper_container(&policy, &options)
        .args(["--check", "/app/probe", "/", "blocked", "mark"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Landlock"));
}

/// A GPU command must load its shared libraries after the helper applies
/// Landlock. The same image must keep those files private for CPU commands.
#[test]
#[ignore = "requires Docker, busybox:1.37.0, and Linux Landlock"]
fn docker_sandbox_loads_cuda_libraries_only_with_a_gpu_grant() {
    let mut fixture = Fixture::new();
    fixture.build_image();

    // Put a real dependency of the probe in a versioned CUDA installation.
    // Exec checks the control device number without opening a physical card.
    let launch = r#"
        mkdir -p /usr/local/cuda-12.8/lib64
        ln -s cuda-12.8 /usr/local/cuda
        mv "$(find /lib* /usr/lib* -name libgcc_s.so.1 -print -quit)" /usr/local/cuda/lib64/
        exec /mantissa-sandbox-init -- /app/probe / blocked mark
    "#;
    let with_device = format!("mknod /dev/nvidiactl c 195 255\n{launch}");
    let options = ["--env", "LD_LIBRARY_PATH=/usr/local/cuda/lib64"];
    let run = |policy: &RuntimeSandboxPolicy, script: &str| {
        fixture
            .helper_container(policy, &options)
            .args(["sh", "-ec", script])
            .output()
            .unwrap()
    };

    let mut policy = Fixture::policy(Path::new("/"), RuntimeSandboxNetworkMode::Blocked);
    let control =
        RuntimeSandboxPathRule::file("/dev/nvidiactl", RuntimeSandboxAccessMode::ReadWrite);
    let mut optional = policy.clone();
    optional.filesystem.push(control.clone().optional());

    for (case, output) in [
        ("device without a grant", run(&policy, &with_device)),
        ("optional grant without a device", run(&optional, launch)),
    ] {
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(127), "{case}: {error}");
        assert!(error.contains("libgcc_s.so.1"), "{case}: {error}");
    }

    policy.filesystem.push(control);
    let gpu = run(&policy, &with_device);
    assert!(
        gpu.status.success(),
        "{}",
        String::from_utf8_lossy(&gpu.stderr)
    );
}

/// A character device mounted at a reserved card path cannot impersonate
/// the NVIDIA card, even when the image user can open it.
#[tokio::test]
#[ignore = "requires Docker, busybox:1.37.0, and Linux Landlock"]
async fn docker_sandbox_rejects_a_substituted_gpu_device() {
    use mantissa::runtime::records::{RuntimeAttachment, RuntimeAttachmentSource};

    let mut fixture = Fixture::new();
    fixture.build_image();
    let backend = DockerRuntimeBackend::new().await.expect("Docker backend");
    let card = PathBuf::from("/dev/nvidia7");
    let policy = RuntimeSandboxPolicy {
        filesystem: vec![RuntimeSandboxPathRule::file(
            &card,
            RuntimeSandboxAccessMode::ReadWrite,
        )],
        ..Default::default()
    };
    let request = RuntimeCreateRequest {
        image: fixture.image.clone().unwrap().into(),
        isolation_mode: IsolationMode::Sandboxed,
        sandbox_policy: Some(policy),
        command: Some(vec!["/bin/true".into()]),
        attachments: vec![RuntimeAttachment {
            id: Default::default(),
            source: RuntimeAttachmentSource::HostPath("/dev/null".into()),
            target: card,
            read_only: false,
        }],
        ..Default::default()
    };

    let error = backend
        .create_instance(request)
        .await
        .expect_err("Docker accepted a different device at the assigned GPU path");

    assert!(
        error
            .to_string()
            .contains("expected character device 195:7"),
        "{error}"
    );
}

/// Check the actual Docker wrapper, including policy restoration on later execs.
#[tokio::test]
#[ignore = "requires Docker, busybox:1.37.0, and Linux Landlock"]
async fn docker_standalone_sandbox_preserves_private_workspace() {
    use mantissa_sandbox_policy::{
        CHECK_READY, HOLD, MANTISSA_SANDBOX_HELPER_PATH, SANDBOX_SESSION,
    };

    let mut fixture = Fixture::new();
    fixture.build_image();
    let backend = DockerRuntimeBackend::new().await.expect("Docker backend");
    let session = "123456781234123412341234567890ab";
    let helper = |mode: &str| {
        vec![
            MANTISSA_SANDBOX_HELPER_PATH.into(),
            mode.into(),
            session.into(),
        ]
    };
    let policy = RuntimeSandboxPolicy {
        working_directory: Some("/tmp".into()),
        filesystem: vec![RuntimeSandboxPathRule::directory(
            "/tmp",
            RuntimeSandboxAccessMode::ReadWrite,
        )],
        network: RuntimeSandboxNetworkMode::Blocked,
    };
    let request = RuntimeCreateRequest {
        name: format!(
            "mantissa-test-{}",
            fixture
                .directory
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
        ),
        image: fixture.image.clone().expect("test image").into(),
        isolation_mode: IsolationMode::Sandboxed,
        sandbox_policy: Some(policy),
        required_features: vec![SANDBOX_SESSION.to_owned()],
        command: Some(helper(HOLD)),
        ..Default::default()
    };

    let id = backend
        .create_instance(request)
        .await
        .expect("create sandbox");
    fixture.containers.push(id.clone());

    let healthcheck = docker(&[
        "inspect",
        "--format",
        "{{json .Config.Healthcheck.Test}}",
        &id,
    ]);
    assert_eq!(
        String::from_utf8_lossy(&healthcheck.stdout).trim(),
        r#"["NONE"]"#,
        "Docker inherited the image health check"
    );

    backend
        .prepare_instance(&id)
        .await
        .expect("prepare sandbox");
    backend.start_instance(&id).await.expect("start sandbox");

    let commands = [
        helper(CHECK_READY),
        vec!["sh".into(), "-c".into(), "echo hello > message".into()],
        vec![
            "sh".into(),
            "-c".into(),
            r#"test "$(cat message)" = hello && ! touch /forbidden"#.into(),
        ],
    ];
    for command in commands {
        let result = backend
            .exec_instance(&id, &command, Some(Duration::from_secs(10)))
            .await
            .expect("exec command");
        assert_eq!(result.exit_code, Some(0), "sandbox command {command:?}");
    }
}
