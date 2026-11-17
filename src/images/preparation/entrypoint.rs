use anyhow::{Context, Result, bail, ensure};

/// Runs Mantissa's private image worker before daemon setup and preserves resource failure reasons.
pub fn run_worker_if_requested() -> Option<std::process::ExitCode> {
    if !std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == super::WORKER_ARGUMENT)
    {
        return None;
    }

    Some(match launch() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("{error:#}");
            std::process::ExitCode::FAILURE
        }
    })
}

/// Sets up isolation in a single-threaded process before any untrusted image data is read.
fn launch() -> Result<u8> {
    let arguments: Vec<_> = std::env::args_os().collect();
    ensure!(
        arguments.len() == 4,
        "image worker requires a stage and isolation paths"
    );

    let stage = arguments[2]
        .to_str()
        .context("image worker stage encoding")?;
    ensure!(
        matches!(stage, "inspect" | "prepare" | "copy"),
        "unknown image worker stage"
    );
    let paths = serde_json::from_str(
        arguments[3]
            .to_str()
            .context("image worker isolation paths encoding")?,
    )
    .context("decode image worker isolation paths")?;

    if let Some(code) = crate::images::isolation::enter(&paths)? {
        return Ok(code);
    }

    Ok(match run(stage) {
        Ok(()) => 0,
        Err(error) => {
            let capacity = error.chain().any(|cause| {
                cause.downcast_ref::<std::io::Error>().is_some_and(|cause| {
                    matches!(cause.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
                })
            }) || output_full();

            eprintln!("{error:#}");

            if capacity {
                super::CAPACITY_EXIT_CODE
            } else if stage == "inspect" {
                super::CONTENT_EXIT_CODE
            } else {
                1
            }
        }
    })
}

/// Detects filesystem exhaustion reported only through an external tool's unsuccessful exit.
fn output_full() -> bool {
    // statvfs initializes this integer-only kernel structure before any fields are inspected.
    let mut status: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c"/output".as_ptr(), &mut status) == 0 })
        && (status.f_bavail == 0 || status.f_favail == 0)
}

/// Runs one host-selected preparation stage inside the worker's private filesystem view.
fn run(stage: &str) -> Result<()> {
    use std::io::Read;

    let mut bytes = Vec::new();
    std::fs::File::open("/input/request.json")
        .context("open image worker request")?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .context("read image worker request")?;
    ensure!(bytes.len() <= 2 * 1024 * 1024, "image worker request limit");

    let request: super::Request =
        serde_json::from_slice(&bytes).context("decode image worker request")?;
    let output = match stage {
        "inspect" => serde_json::to_vec(&super::inspect(&request)?)?,
        "prepare" => serde_json::to_vec(&super::prepare(&request)?)?,
        "copy" => serde_json::to_vec(&super::copy(&request)?)?,
        _ => bail!("unknown image worker stage"),
    };

    std::fs::write("/output/result.json", output).context("write image worker result")?;

    Ok(())
}
