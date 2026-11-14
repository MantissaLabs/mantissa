#[path = "build/ebpf.rs"]
mod ebpf;
#[path = "build/guest.rs"]
mod guest;

/// Builds embedded runtime artifacts through the same path used for release packaging.
fn main() -> anyhow::Result<()> {
    ebpf::build()?;
    guest::build()
}
