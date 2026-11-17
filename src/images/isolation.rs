//! Native restrictions applied by the fresh Mantissa worker before reading image contents.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
mod linux;

/// Host-selected directories and tools exposed inside one preparation worker.
#[derive(Deserialize, Serialize)]
pub(super) struct IsolationPaths {
    pub input: PathBuf,
    pub output: PathBuf,
    pub base: Option<PathBuf>,
    pub umoci: PathBuf,
    pub mke2fs: PathBuf,
}

/// Enters private namespaces before image parsing, or waits for the isolated child to exit.
pub(super) fn enter(paths: &IsolationPaths) -> anyhow::Result<Option<u8>> {
    #[cfg(target_os = "linux")]
    {
        linux::enter(paths)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        anyhow::bail!("image preparation requires Linux namespaces")
    }
}
