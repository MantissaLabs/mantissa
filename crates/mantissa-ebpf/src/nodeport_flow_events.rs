//! Slots shared by both NodePort classifiers and the userspace diagnostics reader.

pub const CREATE: u32 = 0;
pub const CLEAR: u32 = 1;
pub const REVERSE_MISS: u32 = 2;
pub const INVALID_TRANSITION: u32 = 3;
pub const RETURN_BYPASS: u32 = 4;
pub const SOURCE_POLICY_DROP: u32 = 5;

pub const COUNT: u32 = SOURCE_POLICY_DROP + 1;
