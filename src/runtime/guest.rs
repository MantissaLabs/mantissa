//! Embedded boot artifacts for the Firecracker backend. The guest init is built
//! from this checkout and the kernel is built from pinned, verified source.

pub use mantissa_guest::{BUILD, PORT, PROTOCOL, boot_arguments, client, model};

/// Matching kernel and initramfs bytes generated for the host runtime and release bundle.
pub struct GuestBundle {
    pub kernel: &'static [u8],
    pub initramfs: &'static [u8],
    pub kernel_version: &'static str,
    pub kernel_sha256: &'static str,
    pub init_sha256: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/embedded_guest.rs"));
