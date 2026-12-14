//! Temporary signing keys for guest archives used by packaging and cluster tests.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use sigstore_types::DerPublicKey;

pub struct GuestSigner {
    pub signing_key: PathBuf,
    pub verification_key: PathBuf,
}

impl GuestSigner {
    /// Gives the archive writer a protected private key and the test nodes
    /// the matching public key in the same formats used for a release.
    pub fn create(directory: &Path) -> anyhow::Result<Self> {
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
        let signing_key = directory.join("signing-key.der");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&signing_key)?
            .write_all(key.to_pkcs8v1()?.as_ref())?;

        let der: PublicKeyX509Der = key.public_key().as_der()?;
        let public_key = DerPublicKey::new(der.as_ref().to_vec());
        let verification_key = directory.join("verification-key.pem");
        fs::write(&verification_key, public_key.to_pem())?;

        Ok(Self {
            signing_key,
            verification_key,
        })
    }
}
