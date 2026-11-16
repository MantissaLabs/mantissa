#[path = "build/ebpf.rs"]
mod ebpf;

/// Builds embedded eBPF programs while guest artifacts use a separate explicit command.
fn main() -> anyhow::Result<()> {
    ebpf::build()
}
