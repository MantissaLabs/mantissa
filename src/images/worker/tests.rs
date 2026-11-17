use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::json;
use tokio::process::{Child, Command};

use super::{tool_path, worker_executable};
use crate::images::isolation::IsolationPaths;

/// Holds host paths outside the worker's root so lifecycle checks do not depend on the cache.
struct WorkerFixture {
    directory: tempfile::TempDir,
    output: PathBuf,
    child: Child,
}

impl WorkerFixture {
    /// Blocks a trusted test tool with a descendant after checking for inherited host access.
    async fn start() -> Self {
        let directory = tempfile::tempdir_in("/var/tmp").unwrap();
        let input = directory.path().join("input");
        let output = directory.path().join("output");
        std::fs::create_dir(&input).unwrap();
        std::fs::create_dir(&output).unwrap();
        std::fs::write(directory.path().join("host-secret"), b"host-only").unwrap();
        nix::unistd::mkfifo(
            &output.join("release"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();

        let host_directory = std::fs::File::open(directory.path()).unwrap();
        let descriptor = host_directory.as_raw_fd();
        let script = format!(
            "#!/usr/bin/bash
if [[ -e /proc/self/fd/{descriptor}/host-secret ]]
then
    exit 99
fi
/usr/bin/sleep 600 &
printf 'ready\\n' > /output/ready
read -r < /output/release
exit 1
"
        );
        let tool = directory.path().join("blocked-umoci");
        std::fs::write(&tool, script).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();

        let request = json!({
            "layers": [],
            "max_expanded_bytes": 4096,
            "max_inodes": 16,
            "disk_bytes": 4096,
            "disk_inodes": 16,
            "filesystem_uuid": uuid::Uuid::new_v4().to_string(),
            "umoci": "/tools/umoci",
            "mke2fs": "/tools/mke2fs",
        });
        std::fs::write(
            input.join("request.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();

        let paths = IsolationPaths {
            input,
            output: output.clone(),
            base: None,
            umoci: tool,
            mke2fs: tool_path(Path::new("mke2fs")).unwrap(),
        };
        let mut command = Command::new(worker_executable().unwrap());
        command
            .args([super::super::preparation::WORKER_ARGUMENT, "prepare"])
            .arg(serde_json::to_string(&paths).unwrap())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(directory.path().join("diagnostics")).unwrap())
            .kill_on_drop(true);

        // Deliberately inherit a host directory to verify that the native worker closes it.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }

                Ok(())
            });
        }

        let child = command.spawn().unwrap();
        let mut fixture = Self {
            directory,
            output,
            child,
        };
        let ready = tokio::time::timeout(Duration::from_secs(10), async {
            let mut tick = tokio::time::interval(Duration::from_millis(10));

            while !fixture.output.join("ready").exists() {
                if fixture.child.try_wait().unwrap().is_some() {
                    return false;
                }

                tick.tick().await;
            }

            true
        })
        .await;
        assert_eq!(
            ready,
            Ok(true),
            "worker did not reach the test tool: {}",
            std::fs::read_to_string(fixture.directory.path().join("diagnostics")).unwrap()
        );

        fixture
    }

    /// Captures the worker and tool PIDs while the test FIFO keeps the process tree stable.
    fn descendants(&self) -> Vec<u32> {
        let mut pending = vec![self.child.id().unwrap()];
        let mut descendants = Vec::new();

        while let Some(pid) = pending.pop() {
            let children =
                std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap();

            for child in children.split_whitespace() {
                let child = child.parse().unwrap();
                descendants.push(child);
                pending.push(child);
            }
        }

        assert_eq!(
            descendants.len(),
            3,
            "expected namespace init, tool, and sleep"
        );

        descendants
    }
}

/// Waits for processes to stop executing, allowing host init to reap already dead orphans.
async fn wait_terminated(pids: &[u32]) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));

        loop {
            let running = pids.iter().any(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|status| status.rsplit_once(')').map(|(_, tail)| tail.to_owned()))
                    .is_some_and(|status| !status.trim_start().starts_with('Z'))
            });
            if !running {
                return;
            }

            tick.tick().await;
        }
    })
    .await
    .expect("worker descendants kept running after their owner exited");
}

/// Worker success or failure must end background tool processes without relying on cancellation.
#[tokio::test]
async fn image_worker_closes_host_descriptors_and_ends_descendants_after_stage_exit() {
    if std::env::var_os("MANTISSA_RUN_IMAGE_TESTS").is_none() {
        return;
    }

    let mut fixture = WorkerFixture::start().await;
    let descendants = fixture.descendants();

    tokio::fs::write(fixture.output.join("release"), b"finish\n")
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), fixture.child.wait())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(status.code(), Some(1));
    wait_terminated(&descendants).await;
}

/// A daemon-side worker death must terminate its namespace even without a cgroup kill request.
#[tokio::test]
async fn image_worker_parent_death_ends_all_descendants() {
    if std::env::var_os("MANTISSA_RUN_IMAGE_TESTS").is_none() {
        return;
    }

    let mut fixture = WorkerFixture::start().await;
    let descendants = fixture.descendants();

    fixture.child.kill().await.unwrap();

    wait_terminated(&descendants).await;
}
