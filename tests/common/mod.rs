#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_macros)]

use std::{path::PathBuf, sync::Arc};

pub fn temp_db_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

pub fn temp_db(path: &PathBuf) -> Arc<mantissa_store::database::Database> {
    Arc::new(mantissa_store::database::Database::create(path).expect("create redb"))
}

pub fn fixed_noise_keys(byte: u8) -> mantissa_net::noise::NoiseKeys {
    // Deterministic Noise keypair for tests
    mantissa_net::noise::NoiseKeys::from_private_bytes([byte; 32])
}

#[macro_use]
pub mod macros;
pub mod cluster_views;
pub mod convergence;
#[cfg(target_os = "linux")]
pub mod privileged_networking;
pub mod testkit;
