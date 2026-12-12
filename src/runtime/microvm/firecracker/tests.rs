use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::Context;
use futures::FutureExt;
use mantissa_store::database::Database;
use serde_json::json;

use super::*;
use crate::images::config::{ImagesConfig, RegistryConfig, SignaturePolicy};
use crate::images::fixtures::{Artifact, Registry, filesystem_layers};
use crate::images::{ImageError, ImageOwner};
use crate::runtime::records::RuntimeLaunchIdentity;
use crate::runtime::resources::RuntimeOverhead;
use crate::runtime::set::RuntimeSet;
use crate::workload::execution::ResolvedExecution;

static PRIVILEGED_TEST: Mutex<()> = Mutex::const_new(());

mod admission;
mod agents;
mod attach;
mod boot_cache;
mod health;
mod jobs;
mod networking;
mod registry;
mod secrets;
mod session;
mod startup;

/// Run the packaged CLI against the test node's private admin socket.
fn cli_command(state: &std::path::Path) -> Result<tokio::process::Command> {
    let executable = std::env::current_exe()?;
    let test_directory = executable.parent().context("Cargo test directory")?;
    let build_directory = test_directory.parent().context("Cargo build directory")?;
    let binary = build_directory.join("mantissa");
    let mut command = tokio::process::Command::new(binary);
    command
        .env(mantissa_net::paths::STATE_DIR_ENV, state)
        .kill_on_drop(true);

    Ok(command)
}

struct Fixture {
    _directory: tempfile::TempDir,
    _registry: Registry,
    _boot_registry: Registry,
    images: Arc<ImageService>,
    image_config: ImagesConfig,
    database: Arc<Database>,
    config: MicrovmRuntimeConfig,
    store: RuntimeInstanceStore,
    node_id: Uuid,
    accepted: ResolvedExecution,
    next_slot: std::sync::atomic::AtomicU64,
}

impl Fixture {
    /// Serves the verified archive through a private OCI server for this test's downloads.
    async fn new() -> Result<Self> {
        let directory = tempfile::tempdir_in("/var/tmp")?;
        let artifacts = PathBuf::from(
            std::env::var_os("MANTISSA_GUEST_ARTIFACTS")
                .context("signed guest fixture is missing. Run scripts/run-firecracker-tests.sh")?,
        );
        let (boot_registry, reference) = registry::serve_signed_boot_files(&artifacts).await?;
        let payload = directory.path().join("payload");
        let status = std::process::Command::new("rustc")
            .args([
                "--edition=2024",
                "-C",
                "target-feature=+crt-static",
                "-C",
                "link-arg=-s",
                "-O",
            ])
            .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest/payload.rs"))
            .arg("-o")
            .arg(&payload)
            .status()?;
        ensure!(status.success(), "compile runtime guest fixture");
        let architecture = if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        };
        let artifact = Artifact::new(
            architecture,
            filesystem_layers(&std::fs::read(payload)?),
            json!({
                "Entrypoint": ["/payload"],
                "Env": ["GREETING=runtime"],
            }),
            false,
        );
        let registry = Registry::start(&artifact).await;
        let config = MicrovmRuntimeConfig {
            enabled: true,
            state_root: directory.path().join("runtime"),
            cache_root: directory.path().join("cache"),
            boot_bundle: Some(reference),
            boot_signatures: SignaturePolicy {
                required: true,
                public_keys: vec![artifacts.join("verification-key.pem")],
                ..Default::default()
            },
            overhead: RuntimeOverhead {
                generation: 1,
                guest_memory_bytes: 64 << 20,
                host_memory_bytes: 128 << 20,
                cpu_millis: 50,
                max_vcpus: 2,
            },
            max_instances: 2,
            max_parallel_starts: 2,
            preparation_cpu_millis: 1000,
            preparation_memory_bytes: 256 << 20,
            ..Default::default()
        };
        let mut image_config = ImagesConfig {
            disk_headroom_bytes: 32 << 20,
            max_disk_bytes: 128 << 20,
            ..Default::default()
        };
        image_config.registries.insert(
            registry.host.clone(),
            RegistryConfig {
                allow_http: true,
                ..Default::default()
            },
        );
        image_config.registries.insert(
            boot_registry.host.clone(),
            RegistryConfig {
                allow_http: true,
                ..Default::default()
            },
        );
        let database = Arc::new(Database::create(directory.path().join("state.redb"))?);
        let store = RuntimeInstanceStore::new(database.clone())?;
        let images = Arc::new(ImageService::new(
            image_config.clone(),
            config.clone(),
            Some(database.clone()),
        ));
        let mut execution: crate::workload::types::ExecutionSpec<Uuid> =
            serde_json::from_value(json!({
                "image": registry.image(),
                "cpu_millis": 1000,
                "memory_bytes": 64 << 20,
            }))?;
        images
            .resolve_new(&mut execution, ExecutionPlatform::MicroVm, None)
            .await?;
        let accepted = execution
            .resolved_execution
            .context("accepted image metadata")?;

        Ok(Self {
            _directory: directory,
            _registry: registry,
            _boot_registry: boot_registry,
            images,
            image_config,
            database,
            config,
            store,
            node_id: Uuid::new_v4(),
            accepted,
            next_slot: std::sync::atomic::AtomicU64::new(1),
        })
    }

    /// Reopens exactly the same node state while retaining its image-service ownership.
    async fn backend(&self) -> Result<FirecrackerRuntimeBackend> {
        FirecrackerRuntimeBackend::register(
            self.config.clone(),
            self.node_id,
            self.store.clone(),
            self.images.clone(),
            None,
        )
        .await
    }

    /// Drops all cache state so restart tests verify filesystem and database recovery too.
    fn reopen_images(&mut self) {
        self.images = Arc::new(ImageService::new(
            self.image_config.clone(),
            self.config.clone(),
            Some(self.database.clone()),
        ));
    }

    /// Releases the backend lock before restoring the daemon's runtime and image state.
    async fn reopen_backend(
        &mut self,
        backend: &mut Option<FirecrackerRuntimeBackend>,
    ) -> Result<()> {
        drop(backend.take());
        self.reopen_images();
        *backend = Some(self.backend().await?);

        Ok(())
    }

    /// Prepares the signed kernel and initramfs for the admission resolved by this fixture.
    async fn boot(&self) -> Result<PreparedBoot> {
        let platform = self.accepted.platform(std::env::consts::ARCH)?;
        let boot = self
            .images
            .prepare_boot(
                self.accepted
                    .boot_bundle_reference
                    .as_deref()
                    .context("accepted boot reference")?,
                platform
                    .boot_manifest_digest
                    .as_deref()
                    .context("accepted boot architecture")?,
            )
            .await?;

        Ok(boot)
    }

    /// Supplies a verified base and explicit reservation before the backend owns disk allocation.
    async fn request(&self, name: &str) -> Result<RuntimeCreateRequest> {
        let workload_id = Uuid::new_v4();
        let base = self
            .images
            .prepare_application(&self.accepted, None, None)
            .await?;
        let boot = self.boot().await?;
        let reservation = self.config.overhead.reserve(1000, 64 << 20, true)?;

        Ok(RuntimeCreateRequest {
            name: name.into(),
            image: RuntimeImage::Prepared(Arc::new(base)),
            boot: Some(boot),
            launch: Some(RuntimeLaunchIdentity {
                workload_id,
                task_epoch: 1,
                attempt: 1,
                previous_attempt: None,
                slot_ids: vec![
                    self.next_slot
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                ],
            }),
            execution_platform: ExecutionPlatform::MicroVm,
            isolation_mode: IsolationMode::Standard,
            resource_limits: ResourceLimits::from_requests(1000, 64 << 20),
            reservation: Some(reservation),
            ..Default::default()
        })
    }

    /// Starts a real VM from the fixture's admitted application and boot bundle.
    async fn start_vm(&self, backend: &FirecrackerRuntimeBackend, name: &str) -> Result<String> {
        let request = self.request(name).await?;
        let handle = backend.create_instance(request).await?;
        backend.prepare_instance(&handle).await?;
        backend.configure_instance_networks(&handle, &[]).await?;
        backend.start_instance(&handle).await?;

        Ok(handle)
    }

    /// Removes any VM the test owns, even when an assertion unwinds during adoption.
    async fn with_cleanup(
        &mut self,
        exercise: impl AsyncFnOnce(&mut Self, &mut Option<FirecrackerRuntimeBackend>) -> Result<()>,
    ) -> Result<()> {
        let mut active = Some(self.backend().await?);
        let exercise = Box::pin(exercise(self, &mut active));
        let outcome = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;

        let cleanup = async {
            if active.is_none() {
                Box::pin(self.reopen_backend(&mut active)).await?;
            }

            let backend = active
                .as_ref()
                .context("no backend available for cleanup")?;
            Box::pin(self.cleanup(backend)).await
        }
        .await;

        if let Err(error) = &cleanup {
            eprintln!("Firecracker fixture cleanup failed: {error:#}");
        }

        match outcome {
            Ok(result) => result.and(cleanup),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    /// Makes leaked resources a test failure rather than leaving them for a later suite.
    async fn cleanup(&self, backend: &FirecrackerRuntimeBackend) -> Result<()> {
        let handles = backend
            .inner
            .catalog
            .read()
            .instances
            .keys()
            .cloned()
            .collect::<Vec<_>>();

        for handle in handles {
            backend.remove_instance(&handle, true, false).await?;
        }

        ensure!(
            self.store.list()?.is_empty(),
            "test left durable VM ownership"
        );
        let catalog = backend.inner.catalog.read();
        ensure!(
            catalog.free_uids.len() == 2
                && catalog.free_cids.len() == 2
                && catalog.owners.is_empty()
                && catalog.slots.is_empty(),
            "test retained host identities or scheduler capacity"
        );
        drop(catalog);
        ensure!(
            crate::store::local::images::ImageLeaseStore::new(self.database.clone())?
                .list()?
                .is_empty(),
            "test left a private disk lease without runtime ownership"
        );
        std::fs::remove_dir(host::cgroup_parent(self.node_id))?;

        for directory in ["instances", "jailer/firecracker"] {
            let path = self.config.state_root.join(directory);
            if path.try_exists()? {
                ensure!(
                    std::fs::read_dir(&path)?.next().is_none(),
                    "test left VM files or mounts in {}",
                    path.display()
                );
            }
        }

        Ok(())
    }
}

/// Limits privileged VMM creation to the explicit local Firecracker suite.
fn enabled() -> bool {
    std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_some()
}

/// Checks the file modes seen by the jail independently of the daemon umask.
fn check_boot_mode(boot: &PreparedBoot, expected: u32) -> Result<()> {
    for name in ["kernel", "initramfs.cpio"] {
        let permissions = std::fs::metadata(boot.files.directory.join(name))?.permissions();
        let mode = permissions.mode() & 0o777;
        assert_eq!(mode, expected, "{name} has the wrong jail permissions");
    }

    Ok(())
}

/// Confirms the VMM and its mounted files are gone after recovery or removal.
fn check_removed(
    paths: &host::Paths,
    identity: crate::runtime::records::RuntimeProcessIdentity,
) -> Result<()> {
    let pid = i32::try_from(identity.pid)?;
    let same_process_alive = procfs::process::Process::new(pid).is_ok_and(|process| {
        process.is_alive()
            && process
                .stat()
                .is_ok_and(|stat| stat.starttime == identity.start_time_ticks)
    });
    assert!(!same_process_alive, "the removed VMM is still alive");

    for path in [&paths.jail, &paths.instance, &paths.cgroup] {
        assert!(!path.try_exists()?, "teardown left {}", path.display());
    }

    Ok(())
}

/// Exhausts console storage before daemon recovery so a full log cannot hide a broken VM.
fn fill_console(path: &std::path::Path) -> Result<()> {
    use std::io::Write;

    let mut console = std::fs::OpenOptions::new().append(true).open(path)?;
    let result = console.write_all(&vec![b'.'; host::CONSOLE_BYTES as usize]);

    ensure!(
        matches!(result, Err(error) if error.raw_os_error() == Some(libc::ENOSPC)),
        "console writes were not bounded by the private filesystem"
    );

    Ok(())
}

/// Exercises the production runtime route, uncertain start, daemon adoption, stop, and repeated removal.
#[tokio::test]
async fn firecracker_runtime_adopts_the_same_running_application() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("initial runtime backend")?;
            let boot = fixture.boot().await?;
            check_boot_mode(&boot, 0o444)?;

            let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend.clone()));
            let reference = runtimes
                .create_instance(fixture.request("surviving-application").await?)
                .await?;

            runtimes.prepare_instance(&reference).await?;
            ensure!(
                runtimes.start_instance(&reference).await.is_err(),
                "application started before configuration"
            );
            runtimes
                .configure_instance_networks(&reference, &[])
                .await?;
            runtimes
                .configure_instance_networks(&reference, &[])
                .await?;

            let instance = backend.instance(&reference.handle)?;
            let mut instance = instance.lock().await;
            instance.state.awaiting_start = false;
            backend.save(&mut instance, Stage::Starting)?;
            let started = backend.guest_status(&instance, Operation::Start).await?;
            ensure!(
                started.phase == Phase::Running,
                "guest fixture did not start"
            );
            fill_console(&instance.paths.instance.join("console/vmm.log"))?;

            let guest_pid = started.pid;
            let process = instance.record.process.context("saved VMM process")?;
            let paths = instance.paths.clone();
            drop(instance);
            drop(runtimes);

            // Recreate a cache entry left by a daemon running with a private umask.
            for name in ["kernel", "initramfs.cpio"] {
                let mode = std::fs::Permissions::from_mode(0o600);
                std::fs::set_permissions(boot.files.directory.join(name), mode)?;
            }
            drop(boot);

            fixture.config.uid_start += 100;
            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("restored runtime backend")?;
            let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend.clone()));

            let restored_boot = fixture.boot().await?;
            check_boot_mode(&restored_boot, 0o444)?;

            let info = runtimes.inspect_instance(&reference).await?;
            ensure!(
                info.state.running == Some(true),
                "daemon recovery did not adopt the application: {info:?}"
            );
            ensure!(info.state.pid.is_none(), "guest PID escaped as a host PID");
            runtimes.start_instance(&reference).await?;

            let instance = backend.instance(&reference.handle)?;
            let instance = instance.lock().await;
            ensure!(
                instance.state.guest_pid == guest_pid && instance.record.process == Some(process),
                "recovery replaced the original guest or VMM process"
            );
            let previous_cid = instance.state.cid;
            let console = std::fs::metadata(instance.paths.instance.join("console/vmm.log"))?;
            ensure!(
                console.len() > 0 && console.len() <= host::CONSOLE_BYTES,
                "console lost its fixed capacity across daemon recovery"
            );
            drop(instance);

            let command = ["/payload".to_owned(), "exec".to_owned()];
            let result = runtimes
                .exec_instance(&reference, &command, Some(Duration::from_secs(2)))
                .await?;
            assert_eq!(result.exit_code, Some(7));

            let (log_output, mut logs) = tokio::sync::mpsc::channel(1);
            let options = RuntimeLogsOptions {
                follow: true,
                ..Default::default()
            };
            let reader = runtimes.stream_instance_logs(&reference, &options, log_output);
            let receive = async move {
                let frame = logs.recv().await.context("application log frame")?;
                assert_eq!(frame.stream, RuntimeLogStream::StdOut);
                assert_eq!(frame.message, b"ready:runtime\n");
                Ok::<_, anyhow::Error>(())
            };
            let (logs_result, frame_result) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(reader, receive)
            })
            .await?;
            logs_result?;
            frame_result?;

            let usage = runtimes.sample_instance_usage(&reference).await?;
            let vmm = usage.host_vmm.context("VMM cgroup counters")?;
            assert!(usage.memory_current_bytes > 0);
            assert!(vmm.memory_current_bytes > usage.memory_current_bytes);

            let additional = backend
                .create_instance(fixture.request("new-host-identity-range").await?)
                .await?;
            let additional_instance = backend.instance(&additional)?;
            let additional_instance = additional_instance.lock().await;
            ensure!(
                additional_instance.state.cid != previous_cid,
                "a changed UID range reused a surviving VM's vsock address"
            );
            drop(additional_instance);

            backend.prepare_instance(&additional).await?;
            backend
                .configure_instance_networks(&additional, &[])
                .await?;
            backend.start_instance(&additional).await?;
            backend.remove_instance(&additional, true, false).await?;

            runtimes
                .stop_instance(&reference, Some(Duration::from_secs(1)))
                .await?;
            ensure!(
                runtimes.inspect_instance(&reference).await?.state.running == Some(false),
                "stopped VM is still running"
            );
            runtimes.remove_instance(&reference, false, false).await?;
            runtimes.remove_instance(&reference, false, false).await?;
            check_removed(&paths, process)?;

            Ok(())
        })
        .await
}

/// Applies one policy to the initial workload and later exec in a verified guest.
#[tokio::test]
async fn firecracker_runtime_enforces_the_same_policy_for_start_and_exec() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend.clone()));
    let result = async {
        let mut request = fixture.request("sandboxed-application").await?;
        request.isolation_mode = IsolationMode::Sandboxed;
        request.isolation_profile = Some("firecracker-nono".into());
        request.required_features = vec![
            "sandbox-policy".into(),
            "exec".into(),
            "interactive_exec".into(),
        ];
        request.command = Some(vec!["sandbox-main".into()]);
        request.sandbox_policy = Some(RuntimeSandboxPolicy {
            network: RuntimeSandboxNetworkMode::Blocked,
            filesystem: vec![RuntimeSandboxPathRule::directory(
                "/tmp",
                RuntimeSandboxAccessMode::ReadWrite,
            )],
            ..Default::default()
        });

        let runtime = runtimes.create_instance(request).await?;
        runtimes.prepare_instance(&runtime).await?;
        runtimes.configure_instance_networks(&runtime, &[]).await?;
        runtimes.start_instance(&runtime).await?;

        let command = ["/payload".into(), "sandbox-exec".into()];
        let result = runtimes
            .exec_instance(&runtime, &command, Some(Duration::from_secs(2)))
            .await?;

        assert_eq!(result.exit_code, Some(0));
        check_sandboxed_terminal_exec(&runtimes, &runtime).await?;
        assert_eq!(
            runtimes.inspect_instance(&runtime).await?.state.running,
            Some(true)
        );

        Ok::<_, anyhow::Error>(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Exercises the backend's task channels and confirms that the terminal inherits the sandbox.
async fn check_sandboxed_terminal_exec(
    runtimes: &RuntimeSet,
    runtime: &RuntimeInstanceRef,
) -> Result<()> {
    let options = RuntimeExecOptions {
        command: vec!["/payload".into(), "sandbox-terminal-exec".into()],
        stdin: true,
        tty: true,
        tty_width: Some(100),
        tty_height: Some(35),
        ..Default::default()
    };
    let (input, input_rx) = tokio::sync::mpsc::channel(1);
    let (output, mut output_rx) = tokio::sync::mpsc::channel::<RuntimeLogFrame>(1);
    let payload = b"hello guest\n";
    input.send(payload.to_vec()).await?;
    drop(input);

    let read = async {
        let mut bytes = Vec::new();
        while let Some(frame) = output_rx.recv().await {
            ensure!(
                frame.stream == RuntimeLogStream::Console,
                "PTY output must stay combined"
            );
            bytes.extend(frame.message);
        }

        Ok::<_, anyhow::Error>(bytes)
    };
    let exec = runtimes.exec_instance_stream(runtime, &options, output, input_rx);
    let (result, output) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(exec, read) })
            .await
            .context("sandboxed terminal exec did not complete")?;

    let output = String::from_utf8(output?)?;
    let expected = format!("received {} bytes\r\n", payload.len());
    ensure!(
        result?.exit_code == Some(0),
        "sandboxed terminal exec failed: {output:?}"
    );
    ensure!(
        output.ends_with(&expected),
        "guest did not consume stdin before EOF: {output:?}"
    );

    Ok(())
}

/// Reopening the backend before and during a retry keeps the private disk and fences the old boot.
#[tokio::test]
async fn firecracker_runtime_restarts_with_the_same_private_disk() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let name = "restart-private-disk";
    let mut request = fixture.request(name).await?;
    request.command = Some(vec!["write-restart-marker".into()]);
    let handle = backend.create_instance(request.clone()).await?;
    let first = async {
        start_and_wait_for_exit(&backend, &handle, 7)
            .await
            .context("run first boot")?;

        let history = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                backend.list_instances(RuntimeListScope::All).await?;
                drop(backend.inner.log_capture.acquire().await?);

                if let Some(history) = backend.inner.logs.read(&handle)? {
                    return Ok::<_, anyhow::Error>(history);
                }
            }
        })
        .await
        .context("wait for the first boot log checkpoint")??;
        ensure!(
            history.chunks.len() == 1 && history.chunks[0].bytes == b"first boot\n",
            "inventory did not retain the first boot's output"
        );

        fixture
            .store
            .get(handle.parse()?)?
            .context("saved first boot")
    }
    .await;
    if first.is_err() {
        fixture.cleanup(&backend).await?;
    }
    let first = first?;

    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;
    let launch = request.launch.as_mut().context("launch identity")?;
    launch.previous_attempt = Some(launch.attempt);
    launch.attempt += 1;
    request.command = Some(vec!["read-restart-marker".into()]);
    request.env_vars = Some(vec!["GREETING=second boot".to_owned()].into());

    let restarted = async {
        let restarted = backend.create_instance(request.clone()).await?;
        ensure!(restarted == handle, "retry changed the runtime handle");

        Ok::<_, anyhow::Error>(())
    }
    .await;
    if restarted.is_err() {
        fixture.cleanup(&backend).await?;
    }
    restarted?;

    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;
    let result = async {
        let recovered = backend.create_instance(request).await?;
        ensure!(
            recovered == handle,
            "daemon recovery changed the runtime handle"
        );
        let second = fixture
            .store
            .get(handle.parse()?)?
            .context("saved replacement boot")?;
        let first_state = State::decode(&first.backend_state)?;
        let second_state = State::decode(&second.backend_state)?;

        ensure!(
            second_state.application_lease == first_state.application_lease,
            "retry allocated a new application disk"
        );
        ensure!(
            second.boot_generation == first.boot_generation + 1,
            "retry must advance the boot generation exactly once"
        );
        ensure!(second.process.is_none(), "new boot already owns a process");

        let old_boot_paths = first
            .owned_paths
            .iter()
            .filter(|path| !second.owned_paths.contains(path));
        for path in old_boot_paths {
            ensure!(!path.exists(), "old boot still owns {}", path.display());
        }

        start_and_wait_for_exit(&backend, &handle, 0)
            .await
            .context("run replacement boot")?;

        let options = RuntimeLogsOptions {
            follow: true,
            ..Default::default()
        };
        let lines = application_logs(&backend, &handle, options).await?;
        ensure!(
            lines == "first boot\nsecond boot\n",
            "unexpected boot output: {lines:?}"
        );

        Ok::<_, anyhow::Error>(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;
    result.and(cleanup)?;

    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;

    let lines = application_logs(&backend, name, RuntimeLogsOptions::default()).await?;
    assert_eq!(lines, "first boot\nsecond boot\n");

    let last_line = RuntimeLogsOptions {
        follow: true,
        tail: "1".into(),
        ..Default::default()
    };
    let lines = application_logs(&backend, &handle, last_line).await?;
    assert_eq!(lines, "second boot\n");

    fixture.cleanup(&backend).await
}

/// Reads output through the runtime API so retention also exercises name and handle resolution.
async fn application_logs(
    backend: &FirecrackerRuntimeBackend,
    runtime: &str,
    options: RuntimeLogsOptions,
) -> Result<String> {
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<RuntimeLogFrame>(1);
    let read = async {
        let mut bytes = Vec::new();
        while let Some(frame) = receiver.recv().await {
            assert_eq!(frame.stream, RuntimeLogStream::StdOut);
            bytes.extend(frame.message);
        }

        String::from_utf8(bytes)
    };

    let (stream, output) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            backend.stream_instance_logs(runtime, &options, sender),
            read
        )
    })
    .await?;
    stream?;

    Ok(output?)
}

/// Starts one boot and waits for inspect to retain its real application result.
async fn start_and_wait_for_exit(
    backend: &FirecrackerRuntimeBackend,
    handle: &str,
    expected_code: i32,
) -> Result<()> {
    backend.prepare_instance(handle).await?;
    backend.configure_instance_networks(handle, &[]).await?;
    backend.start_instance(handle).await?;

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let info = backend.inspect_instance(handle).await?;
            if let Some(code) = info.state.exit_code {
                ensure!(
                    code == expected_code,
                    "unexpected application exit: {info:?}"
                );
                return Ok::<_, anyhow::Error>(());
            }

            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("wait for application exit")??;

    Ok(())
}

/// A missing trust file blocks new boots while verified live VMs can still be stopped.
#[tokio::test]
async fn firecracker_runtime_recovers_live_guest_without_boot_trust() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;

    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("worker backend")?;
            let handle = fixture.start_vm(backend, "missing-boot-trust").await?;
            let id = Uuid::parse_str(&handle)?;
            let original = fixture.store.get(id)?.context("original VM")?;

            fixture.config.boot_signatures.public_keys =
                vec![fixture._directory.path().join("missing.pub")];
            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("recovered worker backend")?;
            backend.check_health().await?;

            ensure!(
                fixture.boot().await.is_err_and(|error| {
                    matches!(
                        error.downcast_ref::<ImageError>(),
                        Some(ImageError::Verification(_))
                    )
                }),
                "the guest booted without a readable verification key"
            );

            let recovered = fixture.store.get(id)?.context("recovered VM")?;
            let info = backend.inspect_instance(&handle).await?;
            ensure!(
                recovered.process == original.process && info.state.running == Some(true),
                "missing trust file hid the surviving VMM"
            );

            backend.stop_instance(&handle, Some(Duration::ZERO)).await?;
            backend.remove_instance(&handle, false, false).await?;

            Ok(())
        })
        .await
}

/// A missing PID record is recovered from its cgroup, while PID reuse leaves the conflicting process untouched.
#[tokio::test]
async fn firecracker_runtime_recovers_interrupted_spawn_and_rejects_pid_mismatch() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let handle = backend
        .create_instance(fixture.request("interrupted-spawn").await?)
        .await?;
    let result = async {
        backend.prepare_instance(&handle).await?;
        let instance = backend.instance(&handle)?;
        let mut instance = instance.lock().await;
        instance.record.process = None;
        backend.save(&mut instance, Stage::Preparing)?;

        Ok::<_, anyhow::Error>(())
    }
    .await;

    if let Err(error) = result {
        fixture.cleanup(&backend).await?;
        return Err(error);
    }

    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;
    let result = async {
        ensure!(
            backend.inspect_instance(&handle).await?.state.running == Some(false),
            "interrupted spawn survived recovery"
        );
        backend.remove_instance(&handle, true, false).await?;
        let handle = backend
            .create_instance(fixture.request("pid-conflict").await?)
            .await?;
        backend.prepare_instance(&handle).await?;
        let instance = backend.instance(&handle)?;
        let mut instance = instance.lock().await;
        let identity = instance.record.process.context("saved prepared VMM")?;
        instance
            .record
            .process
            .as_mut()
            .context("saved VMM identity")?
            .start_time_ticks += 1;
        backend.save(&mut instance, Stage::Prepared)?;
        drop(instance);

        ensure!(
            backend.stop_instance(&handle, None).await.is_err(),
            "mismatched PID was accepted for signaling"
        );
        ensure!(
            procfs::process::Process::new(identity.pid as i32)?.is_alive(),
            "mismatched process was killed"
        );
        let instance = backend.instance(&handle)?;
        let mut instance = instance.lock().await;
        instance.record.process = Some(identity);
        backend.save(&mut instance, Stage::Prepared)?;
        drop(instance);

        backend.remove_instance(&handle, true, false).await?;

        Ok(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Busy jail cleanup retains disk and identity ownership, then resumes after daemon restart.
#[tokio::test]
async fn firecracker_runtime_keeps_failed_cleanup_owned_and_resumes_removal() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let handle = backend
        .create_instance(fixture.request("cleanup-retry").await?)
        .await?;
    let result = async {
        backend.prepare_instance(&handle).await?;
        backend.stop_instance(&handle, None).await?;
        let instance = backend.instance(&handle)?;
        let instance = instance.lock().await;
        let paths = instance.paths.clone();
        let disk = instance
            .image
            .as_ref()
            .context("owned application disk")?
            .disk_path
            .clone();
        drop(instance);
        let held_mount = paths.instance.join("held-mount");
        std::fs::create_dir(&held_mount)?;
        nix::mount::mount(
            Some("tmpfs"),
            &held_mount,
            Some("tmpfs"),
            nix::mount::MsFlags::MS_NOSUID | nix::mount::MsFlags::MS_NODEV,
            Some("size=4096"),
        )?;
        let removal = backend.remove_instance(&handle, true, false).await;
        let saved = fixture.store.get(Uuid::parse_str(&handle)?);
        let disk_retained = disk.exists();
        let identities_retained = backend.inner.catalog.read().free_uids.len() == 1;
        nix::mount::umount(&held_mount)?;

        ensure!(removal.is_err(), "busy jail cleanup unexpectedly succeeded");
        ensure!(
            saved?.is_some() && disk_retained && identities_retained,
            "failed cleanup released its durable record, application disk, or host identity"
        );

        let base = fixture
            .images
            .prepare_application(&fixture.accepted, None, None)
            .await?;
        let orphan = fixture
            .images
            .private_application(
                ImageOwner {
                    workload_id: Uuid::new_v4(),
                    task_epoch: 1,
                    launch_attempt: 1,
                },
                &base,
                None,
            )
            .await?;

        Ok::<_, anyhow::Error>((paths, orphan.disk_path.clone()))
    }
    .await;

    if result.is_err() {
        fixture.cleanup(&backend).await?;
    }

    let (paths, orphan_disk) = result?;
    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;
    let result = async {
        ensure!(
            fixture.store.get(Uuid::parse_str(&handle)?)?.is_none(),
            "restart did not finish interrupted removal"
        );
        ensure!(
            !paths.jail.exists() && !paths.instance.exists() && !paths.cgroup.exists(),
            "restart left jail resources after removal"
        );
        ensure!(
            !orphan_disk.exists(),
            "restart kept a private disk that never gained runtime ownership"
        );
        backend.remove_instance(&handle, true, false).await?;

        Ok(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Missing host tools block new launches while a surviving VMM remains inspectable and removable.
#[tokio::test]
async fn firecracker_runtime_recovers_existing_vms_without_launch_tools() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let handle = backend
        .create_instance(fixture.request("missing-launch-tools").await?)
        .await?;
    let started = async {
        backend.prepare_instance(&handle).await?;
        backend.configure_instance_networks(&handle, &[]).await?;
        backend.start_instance(&handle).await?;

        Ok::<_, anyhow::Error>(())
    }
    .await;

    if let Err(error) = started {
        fixture.cleanup(&backend).await?;
        return Err(error);
    }

    let installed = std::fs::read_link(host::descriptor_path(&backend.tools()?.firecracker))?;
    drop(backend);
    fixture.config.firecracker = fixture.config.state_root.join("missing-firecracker");
    fixture.reopen_images();
    let backend = fixture.backend().await?;
    let result = async {
        ensure!(
            backend.advertised_support().contracts.is_empty(),
            "missing tools did not withdraw new VM admission"
        );
        ensure!(
            backend.check_health().await.is_err(),
            "missing tools passed runtime health"
        );
        ensure!(
            backend.inspect_instance(&handle).await?.state.running == Some(true),
            "missing launch tools prevented adoption of the existing guest"
        );
        std::os::unix::fs::symlink(&installed, &fixture.config.firecracker)?;
        backend.check_health().await?;
        ensure!(
            !backend.advertised_support().contracts.is_empty(),
            "reinstalling launch tools did not restore VM admission"
        );
        backend
            .stop_instance(&handle, Some(Duration::from_secs(1)))
            .await?;
        backend.remove_instance(&handle, true, false).await?;

        Ok(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}
