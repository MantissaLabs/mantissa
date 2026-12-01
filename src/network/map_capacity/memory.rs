use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use procfs::process::Process;
use procfs::{Current, Meminfo};

/// Read the daemon's memory ceiling at startup. A parent cgroup can limit the
/// daemon even when its own cgroup reports unlimited memory.
pub(super) fn available_bytes() -> Result<u64> {
    let host = Meminfo::current().context("read host memory for eBPF map sizing")?;
    let process = Process::myself().context("open the daemon's procfs entry")?;
    let groups = process.cgroups().context("read the daemon's cgroups")?;
    let mounts = process.mountinfo().context("find cgroup mounts")?;

    let mut available = host.mem_total;
    for group in groups.0 {
        let unified = group.hierarchy == 0;
        if !unified && !group.controllers.iter().any(|name| name == "memory") {
            continue;
        }

        for mount in &mounts.0 {
            let filename = match mount.fs_type.as_str() {
                "cgroup2" if unified => "memory.max",
                "cgroup" if !unified && mount.super_options.contains_key("memory") => {
                    "memory.limit_in_bytes"
                }
                _ => continue,
            };

            let root = unescape_mount_path(&mount.root);
            let path = Path::new(&group.pathname);
            let relative = match path.strip_prefix(&root) {
                Ok(relative) => relative,
                // A process inside a cgroup namespace can report its path
                // relative to the root of a mount inherited from the host.
                Err(_) if path == Path::new("/") => Path::new(""),
                Err(_) => continue,
            };
            let mount_point = unescape_mount_path(&mount.mount_point.to_string_lossy());
            let mount_point = Path::new(&mount_point);

            available = ancestor_limit(mount_point, relative, filename, available)?;
        }
    }

    Ok(available)
}

/// Keep the smallest limit that applies between the daemon and the mount root.
fn ancestor_limit(mount: &Path, relative: &Path, filename: &str, host: u64) -> Result<u64> {
    let cgroup = mount.join(relative);
    let mut available = host;
    for group in cgroup
        .ancestors()
        .take_while(|group| group.starts_with(mount))
    {
        let limit_file = group.join(filename);
        let value = match fs::read_to_string(&limit_file) {
            Ok(value) => value,
            // A hierarchy with the memory controller disabled has no limit file.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("read {}", limit_file.display()));
            }
        };
        let value = value.trim();
        if value == "max" {
            continue;
        }

        let bytes = value
            .parse::<u64>()
            .with_context(|| format!("parse memory limit in {}", limit_file.display()))?;
        available = available.min(bytes);
    }

    Ok(available)
}

/// Mountinfo escapes whitespace and backslashes in path fields.
fn unescape_mount_path(value: &str) -> String {
    value
        .replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A daemon with an unlimited leaf cgroup still uses its parent's lower limit.
    #[test]
    fn memory_limit_includes_parent_cgroups() -> Result<()> {
        let mount = tempfile::tempdir()?;
        let leaf = mount.path().join("service/worker");
        fs::create_dir_all(&leaf)?;
        fs::write(leaf.join("memory.max"), "max\n")?;
        fs::write(mount.path().join("service/memory.max"), "536870912\n")?;

        let available = ancestor_limit(
            mount.path(),
            Path::new("service/worker"),
            "memory.max",
            16 * 1024 * 1024 * 1024,
        )?;

        assert_eq!(
            available,
            512 * 1024 * 1024,
            "the parent's limit should apply"
        );
        Ok(())
    }
}
