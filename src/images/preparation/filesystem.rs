use std::fs::File;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::{FILESYSTEM_BLOCK_BYTES, ImageConfiguration, Prepared, Request};

/// Applies verified layers with umoci and constructs ext4 without mounting the application disk.
pub fn prepare(request: &Request) -> Result<Prepared> {
    ensure!(
        cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0,
        "image preparation must preserve all image UIDs and GIDs"
    );
    ensure!(
        request.disk_bytes > 0 && request.disk_bytes.is_multiple_of(FILESYSTEM_BLOCK_BYTES),
        "invalid application disk size"
    );

    let status = Command::new(&request.umoci)
        .args(["unpack", "--image", "/input:application", "/output/bundle"])
        .stdin(Stdio::null())
        .status()
        .context("start umoci")?;
    ensure!(status.success(), "umoci layer application failed");

    #[derive(Deserialize)]
    struct Configuration {
        config: Option<ImageConfiguration>,
    }

    let config: Configuration = serde_json::from_slice(&std::fs::read("/input/config.json")?)
        .context("source image configuration")?;
    let process = config
        .config
        .unwrap_or_default()
        .resolve(Path::new("/output/bundle/rootfs"))?;

    let image = File::options()
        .write(true)
        .read(true)
        .create_new(true)
        .open("/output/application.ext4")?;
    image.set_len(request.disk_bytes)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let size = i64::try_from(request.disk_bytes)?;
        let result = unsafe { libc::posix_fallocate(image.as_raw_fd(), 0, size) };
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(result))
                .context("preallocate application disk bytes");
        }
    }

    let blocks = (request.disk_bytes / FILESYSTEM_BLOCK_BYTES).to_string();
    let inodes = request.disk_inodes.to_string();
    let status = Command::new(&request.mke2fs)
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-I",
            "256",
            "-m",
            "0",
            "-N",
            &inodes,
            "-U",
            &request.filesystem_uuid,
            "-E",
            "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
            "-d",
            "/output/bundle/rootfs",
            "/output/application.ext4",
            &blocks,
        ])
        .stdin(Stdio::null())
        .status()
        .context("start mke2fs")?;
    ensure!(status.success(), "construct ext4 application disk");
    image
        .sync_all()
        .context("flush prepared application disk")?;

    Ok(Prepared {
        process,
        disk_bytes: request.disk_bytes,
        filesystem_uuid: request.filesystem_uuid.clone(),
    })
}

/// Writes every byte into a distinct preallocated inode so VMs cannot share writable extents.
pub fn copy(request: &Request) -> Result<serde_json::Value> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};

    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }

    let mut source = options.open("/base/application.ext4")?;
    let metadata = source.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.permissions().readonly()
            && metadata.len() == request.disk_bytes,
        "copy source must be a read-only disk of the reserved size"
    );

    let mut target = File::options()
        .write(true)
        .read(true)
        .create_new(true)
        .open("/output/application.ext4")?;
    target.set_len(request.disk_bytes)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let result = unsafe {
            libc::posix_fallocate(target.as_raw_fd(), 0, i64::try_from(request.disk_bytes)?)
        };
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(result))
                .context("reserve private application disk allocation");
        }
    }

    let mut buffer = vec![0u8; 1024 * 1024];
    let mut digest = Sha256::new();

    loop {
        let length = source.read(&mut buffer)?;
        if length == 0 {
            break;
        }

        target.write_all(&buffer[..length])?;
        digest.update(&buffer[..length]);
    }

    // Check the new inode before boot. A guest can change its own filesystem
    // identity even when the saved bytes still match the recorded digest.
    #[cfg(target_os = "linux")]
    {
        let path = Path::new("/output/application.ext4");
        let identity =
            mantissa_guest::filesystem_uuid(path, mantissa_guest::model::Filesystem::Ext4)?;
        ensure!(
            identity == Some(uuid::Uuid::parse_str(&request.filesystem_uuid)?),
            "private disk filesystem UUID differs from the prepared image"
        );
    }

    target.sync_all()?;

    Ok(serde_json::json!({ "digest": format!("sha256:{:x}", digest.finalize()) }))
}
