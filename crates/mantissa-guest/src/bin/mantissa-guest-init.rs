/// Keeps the guest runtime on one thread so child registration and signal reaping
/// cannot race between a successful spawn and recording its PID.
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    tokio::task::LocalSet::new().block_on(&runtime, mantissa_guest::run_init())
}

/// Reports unsupported execution while allowing workspace builds on other platforms.
#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("guest init requires Linux")
}
