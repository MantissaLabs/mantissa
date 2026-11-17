use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};

use super::{Inspection, Request};

/// Validates layer metadata and expansion before umoci is allowed to create any image files.
pub fn inspect(request: &Request) -> Result<Inspection> {
    inspect_layers(request, Path::new("/input/blobs/sha256"))
}

/// Keeps metadata validation independent of extraction and of the worker's fixed input location.
fn inspect_layers(request: &Request, blobs: &Path) -> Result<Inspection> {
    let mut result = Inspection::default();

    for layer in &request.layers {
        let digest = layer
            .digest
            .strip_prefix("sha256:")
            .context("layer digest algorithm")?;
        ensure!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid layer digest"
        );

        let source = File::open(blobs.join(digest)).context("open verified layer")?;
        let source: Box<dyn Read> = if layer.gzip {
            Box::new(MultiGzDecoder::new(source))
        } else {
            Box::new(source)
        };

        let remaining = request
            .max_expanded_bytes
            .checked_sub(result.archive_bytes)
            .context("expanded layer limit")?;
        let reader = CheckedReader {
            source,
            digest: Sha256::new(),
            bytes: 0,
            limit: remaining,
        };
        let mut archive = tar::Archive::new(reader);

        for entry in archive.entries().context("read layer archive")? {
            let mut entry = entry.context("read layer entry")?;
            validate_path(&entry.path().context("layer entry path")?)?;
            let kind = entry.header().entry_type();
            ensure!(
                entry.header().uid()? < u32::MAX as u64 && entry.header().gid()? < u32::MAX as u64,
                "image file ownership exceeds Linux IDs"
            );
            ensure!(
                kind.is_file() || kind.is_dir() || kind.is_symlink() || kind.is_hard_link(),
                "unsupported layer entry type"
            );

            if kind.is_hard_link() {
                validate_path(
                    &entry
                        .link_name()
                        .context("hard link target")?
                        .context("missing hard link target")?,
                )?;
            }

            if let Some(extensions) = entry
                .pax_extensions()
                .context("read extended layer metadata")?
            {
                for extension in extensions {
                    let extension = extension.context("invalid extended layer metadata")?;
                    let key = extension.key().context("extended metadata name")?;
                    if matches!(key, "uid" | "gid") {
                        ensure!(
                            extension.value()?.parse::<u64>()? < u32::MAX as u64,
                            "extended image file ownership exceeds Linux IDs"
                        );
                    }

                    if let Some(name) = key.strip_prefix("SCHILY.xattr.") {
                        ensure!(
                            name.starts_with("user.") || name == "security.capability",
                            "unsupported image extended attribute"
                        );
                        ensure!(
                            extension.value_bytes().len() <= 64 * 1024,
                            "extended attribute size limit"
                        );
                    } else {
                        ensure!(
                            matches!(
                                key,
                                "path"
                                    | "linkpath"
                                    | "size"
                                    | "uid"
                                    | "gid"
                                    | "uname"
                                    | "gname"
                                    | "mtime"
                                    | "atime"
                                    | "ctime"
                            ),
                            "unsupported extended layer metadata"
                        );
                    }
                }
            }

            // Parent directories can be absent from the tar and still be created by umoci.
            let path_inodes = entry
                .path()?
                .components()
                .filter(|part| matches!(part, Component::Normal(_)))
                .count()
                .max(1) as u64;
            result.inodes = result
                .inodes
                .checked_add(path_inodes)
                .filter(|count| *count <= request.max_inodes)
                .context("image inode limit")?;

            if kind.is_file() {
                result.file_bytes = result
                    .file_bytes
                    .checked_add(entry.size())
                    .filter(|bytes| *bytes <= request.max_expanded_bytes)
                    .context("expanded file limit")?;
            }

            io::copy(&mut entry, &mut io::sink()).context("validate complete layer entry")?;
        }

        let mut reader = archive.into_inner();
        io::copy(&mut reader, &mut io::sink()).context("validate complete layer stream")?;
        result.archive_bytes = result
            .archive_bytes
            .checked_add(reader.bytes)
            .context("expanded archive size overflow")?;
        ensure!(
            format!("sha256:{:x}", reader.digest.finalize()) == layer.diff_id,
            "uncompressed layer digest mismatch"
        );
    }

    Ok(result)
}

#[cfg(test)]
mod tests;

/// Layer member and hard-link names must stay beneath the application root.
fn validate_path(path: &Path) -> Result<()> {
    ensure!(
        path.as_os_str().len() <= 4096,
        "layer path exceeds Linux path capacity"
    );
    let mut depth = 0usize;

    for component in path.components() {
        match component {
            Component::Normal(part) => {
                ensure!(
                    part.len() <= 255,
                    "layer filename exceeds Linux name capacity"
                );
                depth += 1;
            }
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => bail!("layer path escapes its root"),
        }
    }

    Ok(())
}

struct CheckedReader<R> {
    source: R,
    digest: Sha256,
    bytes: u64,
    limit: u64,
}

impl<R: Read> Read for CheckedReader<R> {
    /// Caps decompressed bytes read by the archive parser and computes the layer digest.
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let size = self.source.read(output)?;
        self.bytes = self
            .bytes
            .checked_add(size as u64)
            .filter(|bytes| *bytes <= self.limit)
            .ok_or_else(|| io::Error::other("expanded image byte limit"))?;
        self.digest.update(&output[..size]);

        Ok(size)
    }
}
