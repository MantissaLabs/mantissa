//! Guest executable built from this checkout for use with a separately supplied kernel.

pub use mantissa_guest::{BUILD, PORT, PROTOCOL, boot_arguments, client, model};

/// Static guest executable and its digest, used when preparing a microVM filesystem.
pub struct GuestProgram {
    pub bytes: &'static [u8],
    pub sha256: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/embedded_guest.rs"));
