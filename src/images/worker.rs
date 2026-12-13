use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use super::config::ImagesConfig;
use super::{ImageError, ImageResult};

#[cfg(all(test, target_os = "linux"))]
mod tests;

/// The whole preparation pool shares one CPU and memory budget, independent of waiting workloads.
pub(super) struct WorkerPool {
    pub permits: Arc<tokio::sync::Semaphore>,
    configuration: Arc<ImagesConfig>,
    pub(super) group: PathBuf,
    executable: PathBuf,
    umoci: PathBuf,
    mke2fs: PathBuf,
    pub fingerprint: String,
}

impl WorkerPool {
    /// Creates a private cgroup beneath the node's delegated controllers before running tools.
    pub(super) async fn new(
        configuration: Arc<ImagesConfig>,
        cache_root: &Path,
        cpu_millis: u64,
        memory_bytes: u64,
        workers: usize,
    ) -> ImageResult<Self> {
        if !cfg!(target_os = "linux") || unsafe { libc::geteuid() } != 0 {
            return Err(ImageError::Preparation(
                "filesystem preparation requires Linux with root ownership preservation".into(),
            ));
        }

        let executable = worker_executable()?;
        let umoci = tool_path(&configuration.umoci)?;
        let mke2fs = tool_path(&configuration.mke2fs)?;

        let name = blake3::hash(cache_root.as_os_str().as_encoded_bytes()).to_hex();
        let group = PathBuf::from(format!("/sys/fs/cgroup/mantissa-images-{}", &name[..16]));

        if group.exists() {
            tokio::fs::write(group.join("cgroup.kill"), b"1")
                .await
                .map_err(worker_io)?;
            wait_empty(&group).await?;
            remove_groups(&group).await?;
        }

        tokio::fs::create_dir(&group).await.map_err(worker_io)?;
        let quota = cpu_millis
            .checked_mul(100)
            .ok_or_else(|| ImageError::Limit("preparation CPU quota".into()))?;

        for (name, value) in [
            ("cpu.max", format!("{quota} 100000")),
            ("memory.max", memory_bytes.to_string()),
            ("memory.swap.max", "0".into()),
            ("memory.oom.group", "1".into()),
            ("pids.max", "256".into()),
            ("cgroup.subtree_control", "+cpu +memory +pids".into()),
        ] {
            tokio::fs::write(group.join(name), value)
                .await
                .map_err(worker_io)?;
        }

        let mut fingerprint = blake3::Hasher::new();
        let mut inputs = vec![umoci.as_path(), mke2fs.as_path()];
        if Path::new("/etc/mke2fs.conf").exists() {
            inputs.push(Path::new("/etc/mke2fs.conf"));
        }

        for path in inputs {
            let mut file = tokio::fs::File::open(path).await.map_err(worker_io)?;
            let mut buffer = vec![0u8; 64 * 1024];

            loop {
                let length = file.read(&mut buffer).await.map_err(worker_io)?;
                if length == 0 {
                    break;
                }

                fingerprint.update(&buffer[..length]);
            }
        }

        Ok(Self {
            permits: Arc::new(tokio::sync::Semaphore::new(workers)),
            configuration,
            group,
            executable,
            umoci,
            mke2fs,
            fingerprint: fingerprint.finalize().to_hex().to_string(),
        })
    }

    /// Runs only trusted tools with verified inputs, private namespaces, and no inherited login data.
    pub(super) async fn run<T: DeserializeOwned>(
        &self,
        stage: &str,
        input: &Path,
        output: &Path,
        base: Option<&Path>,
        cancellation: &CancellationToken,
    ) -> ImageResult<T> {
        let group = self.group.join(uuid::Uuid::new_v4().to_string());
        tokio::fs::create_dir(&group).await.map_err(worker_io)?;

        let result = async {
            tokio::fs::write(group.join("pids.max"), b"128")
                .await
                .map_err(worker_io)?;

            self.run_group(stage, input, output, base, &group, cancellation)
                .await
        }
        .await;

        let cleanup = wait_empty(&group).await;
        if cleanup.is_ok() {
            let _ = tokio::fs::remove_dir(&group).await;
        }
        cleanup?;

        result
    }

    /// Attaches the child to its cgroup before exec and waits for its entire PID namespace to exit.
    async fn run_group<T: DeserializeOwned>(
        &self,
        stage: &str,
        input: &Path,
        output: &Path,
        base: Option<&Path>,
        group: &Path,
        cancellation: &CancellationToken,
    ) -> ImageResult<T> {
        #[cfg(target_os = "linux")]
        use std::os::fd::AsRawFd;
        use std::process::Stdio;

        #[cfg(target_os = "linux")]
        let membership = std::fs::OpenOptions::new()
            .write(true)
            .open(group.join("cgroup.procs"))
            .map_err(worker_io)?;

        let paths = super::isolation::IsolationPaths {
            input: input.to_path_buf(),
            output: output.to_path_buf(),
            base: base.map(Path::to_path_buf),
            umoci: self.umoci.clone(),
            mke2fs: self.mke2fs.clone(),
        };
        let paths = serde_json::to_string(&paths)
            .map_err(|_| ImageError::Preparation("encode image worker paths".into()))?;

        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C")
            .arg(super::preparation::WORKER_ARGUMENT)
            .arg(stage)
            .arg(paths)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // No allocation or asynchronous Rust code can run between fork and exec.
        #[cfg(target_os = "linux")]
        let parent = unsafe { libc::getpid() };
        #[cfg(target_os = "linux")]
        unsafe {
            command.pre_exec(move || {
                if libc::write(membership.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                    return Err(std::io::Error::last_os_error());
                }

                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }

                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }

                Ok(())
            });
        }

        let oom_kills = self.oom_kills().await;
        let mut child = command
            .spawn()
            .map_err(|_| ImageError::Preparation("start isolated image worker".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ImageError::Preparation("image worker stderr".into()))?;

        let wait = async {
            let output = async {
                let mut bytes = Vec::new();
                stderr
                    .take(64 * 1024 + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .map(|_| bytes)
            };

            let (status, output) = tokio::join!(child.wait(), output);
            let status = status.map_err(worker_io)?;
            let output = output.map_err(worker_io)?;

            if output.len() > 64 * 1024 {
                return Err(ImageError::Limit("image worker diagnostics".into()));
            }

            if !status.success() {
                let diagnostics: String = String::from_utf8_lossy(&output)
                    .chars()
                    .take(4096)
                    .collect();
                let message = format!("{stage} worker exited with {status}: {diagnostics}");

                if self.oom_kills().await > oom_kills {
                    return Err(ImageError::Capacity(
                        "image worker memory budget exhausted".into(),
                    ));
                }

                return Err(match status.code() {
                    Some(code)
                        if code == i32::from(crate::images::preparation::CAPACITY_EXIT_CODE) =>
                    {
                        ImageError::Capacity(message)
                    }
                    Some(code)
                        if code == i32::from(crate::images::preparation::CONTENT_EXIT_CODE) =>
                    {
                        ImageError::Verification(message)
                    }
                    _ => ImageError::Preparation(message),
                });
            }

            Ok(())
        };

        let result = tokio::select! {
            _ = cancellation.cancelled() => Err(ImageError::Cancelled),
            result = tokio::time::timeout(Duration::from_secs(self.configuration.deadline_secs), wait) => {
                result.unwrap_or_else(|_| Err(ImageError::Preparation("image worker deadline exceeded".into())))
            }
        };

        if result.is_err() {
            let _ = tokio::fs::write(group.join("cgroup.kill"), b"1").await;
            let _ = child.kill().await;
            let _ = child.wait().await;
        }

        result?;

        let path = output.join("result.json");
        let mut bytes = Vec::new();
        tokio::fs::File::open(&path)
            .await
            .map_err(worker_io)?
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(worker_io)?;

        if bytes.len() > 2 << 20 {
            return Err(ImageError::Limit("image worker result".into()));
        }

        serde_json::from_slice(&bytes)
            .map_err(|_| ImageError::Verification("image worker result encoding".into()))
    }

    /// Identifies kernel memory-limit kills so resource exhaustion is not reported as image corruption.
    async fn oom_kills(&self) -> u64 {
        tokio::fs::read_to_string(self.group.join("memory.events"))
            .await
            .ok()
            .and_then(|events| {
                events.lines().find_map(|line| {
                    line.strip_prefix("oom_kill ")
                        .and_then(|count| count.parse().ok())
                })
            })
            .unwrap_or(0)
    }
}

impl Drop for WorkerPool {
    /// Removes the pool only after its shared owners and all worker jobs have finished.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.group);
    }
}

/// Waits for kernel ownership to end before staging files or their byte reservations are released.
async fn wait_empty(group: &Path) -> ImageResult<()> {
    let start = tokio::time::Instant::now();
    let mut warned = false;
    let mut tick = tokio::time::interval(Duration::from_millis(100));

    loop {
        match tokio::fs::read_to_string(group.join("cgroup.events")).await {
            Ok(events) if events.lines().any(|line| line == "populated 0") => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            _ => {}
        }

        if !warned && start.elapsed() >= Duration::from_secs(10) {
            tracing::warn!(
                group = %group.display(),
                "waiting for image worker exit before releasing its files and storage reservation"
            );
            warned = true;
        }

        // A task blocked in kernel I/O can outlive SIGKILL. Its files remain reserved until exit.
        tick.tick().await;
    }
}

/// Removes abandoned worker groups after the cache lock excludes another active daemon.
async fn remove_groups(group: &Path) -> ImageResult<()> {
    let mut entries = tokio::fs::read_dir(group).await.map_err(worker_io)?;

    while let Some(entry) = entries.next_entry().await.map_err(worker_io)? {
        if entry.file_type().await.map_err(worker_io)?.is_dir() {
            tokio::fs::remove_dir(entry.path())
                .await
                .map_err(worker_io)?;
        }
    }

    tokio::fs::remove_dir(group).await.map_err(worker_io)
}

/// Reuses Mantissa itself, with the normal built executable selected when a test harness is running.
fn worker_executable() -> ImageResult<PathBuf> {
    let executable = std::env::current_exe().map_err(worker_io)?;
    #[cfg(any(test, feature = "testkit"))]
    if let Some(directory) = executable
        .parent()
        .filter(|directory| directory.file_name().is_some_and(|name| name == "deps"))
    {
        let directory = directory.parent().ok_or_else(|| {
            ImageError::Preparation("Mantissa test build directory is unavailable".into())
        })?;

        return directory.join("mantissa").canonicalize().map_err(worker_io);
    }

    executable.canonicalize().map_err(worker_io)
}

/// Find the executable while the daemon still has a PATH. The image worker
/// runs with an empty environment and needs an absolute path for each tool.
pub(super) fn tool_path(path: &Path) -> ImageResult<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let candidate = if path.components().count() > 1 {
        path.to_owned()
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|directory| directory.join(path))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| {
                ImageError::Preparation(format!("missing image tool {}", path.display()))
            })?
    };

    let resolved = candidate.canonicalize().map_err(worker_io)?;
    let metadata = resolved.metadata().map_err(worker_io)?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(ImageError::Preparation(format!(
            "image tool {} is not executable",
            resolved.display()
        )));
    }

    Ok(resolved)
}

/// Keeps preparation diagnostics independent of credential-bearing process output.
fn worker_io(error: std::io::Error) -> ImageError {
    ImageError::storage(error, "worker filesystem or cgroup operation")
}
