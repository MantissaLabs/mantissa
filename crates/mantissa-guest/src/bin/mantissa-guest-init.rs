/// Reports provenance to native packaging checks or starts the single-threaded guest.
/// One runtime thread keeps child registration and signal reaping from racing.
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--identity")])
    {
        println!("{} {}", mantissa_guest::PROTOCOL, mantissa_guest::BUILD);
        return Ok(());
    }

    anyhow::ensure!(
        std::env::args_os().len() == 1,
        "unexpected guest init arguments"
    );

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
