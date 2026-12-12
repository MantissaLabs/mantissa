use crate::secrets::master_key::envelope::{MASTER_KEY_SIZE, MasterKeyDescriptor};
use crate::secrets::types::SecretCiphertext;
use crate::store::local::{MasterKeyRecord, SecretMasterStore};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use parking_lot::RwLock;
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::sync::Arc;
use uuid::Uuid;

const AAD_PREFIX: &[u8] = b"mantissa.secret.v1";

/// In-memory key material used to encrypt and decrypt secret payloads.
#[derive(Clone)]
pub struct SecretKeyring {
    inner: Arc<Inner>,
}

struct Inner {
    master_store: SecretMasterStore,
    cache: RwLock<HashMap<Uuid, MasterKeyRecord>>,
    current_descriptor: RwLock<MasterKeyDescriptor>,
}

impl SecretKeyring {
    /// Constructs a keyring bound to the provided master key store and active record.
    pub fn new(master_store: SecretMasterStore, active: MasterKeyRecord) -> Self {
        let mut cache = HashMap::new();
        let current_descriptor = active.descriptor.clone();
        cache.insert(active.key_id(), active);
        let inner = Inner {
            master_store,
            cache: RwLock::new(cache),
            current_descriptor: RwLock::new(current_descriptor),
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Returns the current encrypted master key id.
    pub fn current_key_id(&self) -> Uuid {
        self.inner.current_descriptor.read().key_id
    }

    /// Return the active record to callers that need to grant the current key.
    pub fn current_record(&self) -> io::Result<MasterKeyRecord> {
        self.record(self.current_key_id())
    }

    /// Only a cold historical key needs passphrase derivation. Keep that
    /// work off the RPC executor during joins and registry transitions.
    pub(crate) async fn snapshot_keys(
        &self,
        ids: BTreeSet<Uuid>,
    ) -> io::Result<Vec<MasterKeyRecord>> {
        {
            let cache = self.inner.cache.read();
            let cached: Option<Vec<_>> = ids.iter().map(|id| cache.get(id).cloned()).collect();
            if let Some(records) = cached {
                return Ok(records);
            }
        }

        let keyring = self.clone();
        tokio::task::spawn_blocking(move || ids.into_iter().map(|id| keyring.record(id)).collect())
            .await
            .map_err(io::Error::other)?
    }

    /// Cache the descriptor with the plaintext so joining workers can receive
    /// historical snapshot keys without unwrapping each envelope on every join.
    fn record(&self, id: Uuid) -> io::Result<MasterKeyRecord> {
        if let Some(record) = self.inner.cache.read().get(&id) {
            return Ok(record.clone());
        }

        let record = self
            .inner
            .master_store
            .load_key(id)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "master key missing"))?;
        self.cache_key(&record);

        Ok(record)
    }

    /// Installs `record` as the new active master key while caching its material.
    pub fn install_current(&self, record: &MasterKeyRecord) {
        // Keep previous keys in memory and on disk. Rotation rewraps secrets to
        // the new key, but a node can still read older replicated ciphertext
        // while the cluster converges or while historical versions are retained.
        self.cache_key(record);
        *self.inner.current_descriptor.write() = record.descriptor.clone();
    }

    /// Caches one non-current master key for future decrypts by key id.
    pub fn cache_key(&self, record: &MasterKeyRecord) {
        let mut cache = self.inner.cache.write();
        cache.insert(record.key_id(), record.clone());
    }

    /// Rebuilds a master key record from cached key material and replicated metadata.
    ///
    /// Reconciliation imports a replicated grant by wrapping it locally and
    /// caching the plaintext in the same pass. When that grant is also the
    /// replicated current key, adoption can use this method instead of loading
    /// the freshly persisted envelope and paying a second passphrase KDF.
    pub fn cached_record(
        &self,
        descriptor: &MasterKeyDescriptor,
    ) -> io::Result<Option<MasterKeyRecord>> {
        let cache = self.inner.cache.read();
        cache
            .get(&descriptor.key_id)
            .map(|record| MasterKeyRecord::new(descriptor.clone(), record.key.clone()))
            .transpose()
    }

    /// Borrows one master key by id for immediate cryptographic use.
    fn with_master_key<R>(
        &self,
        key_id: Uuid,
        f: impl FnOnce(&[u8; MASTER_KEY_SIZE]) -> io::Result<R>,
    ) -> io::Result<R> {
        {
            let cache = self.inner.cache.read();
            if let Some(record) = cache.get(&key_id) {
                return f(record.key.as_bytes());
            }
        }

        let record = self.record(key_id)?;
        f(record.key.as_bytes())
    }

    /// Encrypts a secret version and authenticates its identifiers for storage and replication.
    pub fn encrypt(
        &self,
        secret_id: Uuid,
        version_id: Uuid,
        plaintext: &[u8],
    ) -> io::Result<SecretCiphertext> {
        self.encrypt_payload(secret_context(secret_id, version_id), plaintext)
    }

    /// Bind an encrypted payload to its purpose as well as its IDs. Snapshot
    /// configuration must never be readable through the ordinary secrets API.
    pub(crate) fn encrypt_payload(
        &self,
        context: Vec<u8>,
        plaintext: &[u8],
    ) -> io::Result<SecretCiphertext> {
        let nonce = Self::random_nonce()?;
        let descriptor = self.inner.current_descriptor.read().clone();
        let aad = Self::aad(context, descriptor.key_id, descriptor.generation);

        let ciphertext = self.with_master_key(descriptor.key_id, |master_key| {
            let aead = ChaCha20Poly1305::new(Key::from_slice(master_key));
            aead.encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("secret encryption failed"))
        })?;

        Ok(SecretCiphertext {
            master_key_id: descriptor.key_id,
            master_key_generation: descriptor.generation,
            nonce,
            ciphertext,
        })
    }

    /// Returns plaintext only after verifying the encrypted payload and its secret version.
    /// ChaCha20-Poly1305 detects tampering without storing a hash of the plaintext.
    pub fn decrypt(
        &self,
        secret_id: Uuid,
        version_id: Uuid,
        envelope: &SecretCiphertext,
    ) -> io::Result<Vec<u8>> {
        self.decrypt_payload(secret_context(secret_id, version_id), envelope)
    }

    /// Check the expected purpose before exposing payload bytes to the caller.
    pub(crate) fn decrypt_payload(
        &self,
        context: Vec<u8>,
        envelope: &SecretCiphertext,
    ) -> io::Result<Vec<u8>> {
        let aad = Self::aad(
            context,
            envelope.master_key_id,
            envelope.master_key_generation,
        );

        self.with_master_key(envelope.master_key_id, |master_key| {
            let aead = ChaCha20Poly1305::new(Key::from_slice(master_key));
            aead.decrypt(
                Nonce::from_slice(&envelope.nonce),
                Payload {
                    msg: envelope.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "secret decrypt failed"))
        })
    }

    /// Generates one random nonce for ChaCha20-Poly1305 secret payloads.
    fn random_nonce() -> io::Result<[u8; 12]> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce)?;
        Ok(nonce)
    }

    /// Authenticate the key identity along with the caller's record context.
    fn aad(mut context: Vec<u8>, master_key_id: Uuid, master_key_generation: u64) -> Vec<u8> {
        context.extend_from_slice(master_key_id.as_bytes());
        context.extend_from_slice(&master_key_generation.to_be_bytes());
        context
    }
}

/// Keep each secret version bound to its original IDs. Reserve space for
/// the master key ID and generation that the keyring authenticates as well.
fn secret_context(secret_id: Uuid, version_id: Uuid) -> Vec<u8> {
    let mut context = Vec::with_capacity(AAD_PREFIX.len() + 56);
    context.extend_from_slice(AAD_PREFIX);
    context.extend_from_slice(secret_id.as_bytes());
    context.extend_from_slice(version_id.as_bytes());
    context
}

#[cfg(test)]
mod tests {
    use super::SecretKeyring;
    use crate::secrets::master_key::envelope::PassphraseProvider;
    use crate::store::local::SecretMasterStore;
    use mantissa_store::database::Database;
    use std::sync::Arc;
    use tempfile::tempdir;
    use uuid::Uuid;

    /// Builds a temporary wrapped master-key store for crypto tests.
    fn temp_store() -> (SecretMasterStore, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.redb");
        let db = Arc::new(Database::create(db_path).unwrap());
        let envelope_provider = Arc::new(PassphraseProvider::for_test().unwrap());
        let store = SecretMasterStore::new(db, envelope_provider).expect("open store");
        (store, dir)
    }

    /// Secret consumers must receive the original bytes after encryption and decryption.
    #[test]
    fn encrypt_decrypt_roundtrip() {
        let (store, _dir) = temp_store();
        let record = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store, record);
        let secret_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();

        let ciphertext = keyring
            .encrypt(secret_id, version_id, b"super-secret")
            .expect("encrypt");
        let plaintext = keyring
            .decrypt(secret_id, version_id, &ciphertext)
            .expect("decrypt");

        assert_eq!(plaintext, b"super-secret");
    }

    /// Authenticated secret identifiers prevent copying ciphertext into another secret.
    #[test]
    fn decrypt_rejects_wrong_secret_id() {
        let (store, _dir) = temp_store();
        let record = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store, record);
        let version_id = Uuid::new_v4();
        let ciphertext = keyring
            .encrypt(Uuid::new_v4(), version_id, b"super-secret")
            .expect("encrypt");

        assert!(
            keyring
                .decrypt(Uuid::new_v4(), version_id, &ciphertext)
                .is_err()
        );
    }

    /// The authentication tag binds ciphertext to the recorded master-key generation.
    #[test]
    fn decrypt_rejects_tampered_master_key_generation() {
        let (store, _dir) = temp_store();
        let record = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store, record);
        let secret_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();
        let mut ciphertext = keyring
            .encrypt(secret_id, version_id, b"super-secret")
            .expect("encrypt");
        ciphertext.master_key_generation = ciphertext.master_key_generation.saturating_add(1);

        assert!(keyring.decrypt(secret_id, version_id, &ciphertext).is_err());
    }

    /// Altered payloads, authentication tags, and nonces must be rejected
    /// before any plaintext reaches secret consumers.
    #[test]
    fn decrypt_rejects_tampered_ciphertext_tag_and_nonce() {
        let (store, _dir) = temp_store();
        let record = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store, record);
        let secret_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();
        let ciphertext = keyring
            .encrypt(secret_id, version_id, b"super-secret")
            .expect("encrypt");

        let mut changed_payload = ciphertext.clone();
        changed_payload.ciphertext[0] ^= 1;
        let mut changed_tag = ciphertext.clone();
        *changed_tag
            .ciphertext
            .last_mut()
            .expect("authentication tag") ^= 1;
        let mut changed_nonce = ciphertext;
        changed_nonce.nonce[0] ^= 1;

        for (component, changed) in [
            ("payload", changed_payload),
            ("authentication tag", changed_tag),
            ("nonce", changed_nonce),
        ] {
            let error = keyring
                .decrypt(secret_id, version_id, &changed)
                .expect_err("tampering must be rejected");

            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{component}"
            );
        }
    }

    /// Authenticated version identifiers prevent treating old ciphertext as a newer secret version.
    #[test]
    fn decrypt_rejects_wrong_version_id() {
        let (store, _dir) = temp_store();
        let record = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store, record);
        let secret_id = Uuid::new_v4();
        let ciphertext = keyring
            .encrypt(secret_id, Uuid::new_v4(), b"super-secret")
            .expect("encrypt");

        let error = keyring
            .decrypt(secret_id, Uuid::new_v4(), &ciphertext)
            .expect_err("wrong version must be rejected");

        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    /// Fresh nonces keep repeated secret values from producing matching ciphertext.
    #[test]
    fn encrypt_randomizes_repeated_plaintext() {
        let (store, _dir) = temp_store();
        let record = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store, record);
        let secret_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();

        let first = keyring
            .encrypt(secret_id, version_id, b"super-secret")
            .expect("first encryption");
        let second = keyring
            .encrypt(secret_id, version_id, b"super-secret")
            .expect("second encryption");

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    /// Master-key rotation must preserve decryption of secret versions encrypted with older keys.
    #[test]
    fn decrypt_uses_historical_key_after_rotation() {
        let (store, _dir) = temp_store();
        let initial = store.ensure_current().expect("ensure master");
        let keyring = SecretKeyring::new(store.clone(), initial);
        let secret_id = Uuid::new_v4();
        let old_version_id = Uuid::new_v4();
        let new_version_id = Uuid::new_v4();

        let cipher_old = keyring
            .encrypt(secret_id, old_version_id, b"old")
            .expect("encrypt old");
        let initial_key_id = cipher_old.master_key_id;
        let initial_generation = cipher_old.master_key_generation;

        let rotated = store
            .rotate(
                crate::cluster::ClusterViewId::legacy_default(),
                Uuid::new_v4(),
            )
            .expect("rotate");
        keyring.install_current(&rotated);

        let cipher_new = keyring
            .encrypt(secret_id, new_version_id, b"new")
            .expect("encrypt new");

        assert_eq!(cipher_old.master_key_id, initial_key_id);
        assert_eq!(cipher_old.master_key_generation, initial_generation);
        assert_eq!(cipher_new.master_key_id, rotated.key_id());
        assert_eq!(cipher_new.master_key_generation, rotated.generation());
        assert_eq!(
            keyring
                .decrypt(secret_id, old_version_id, &cipher_old)
                .expect("decrypt old"),
            b"old"
        );
        assert_eq!(
            keyring
                .decrypt(secret_id, new_version_id, &cipher_new)
                .expect("decrypt new"),
            b"new"
        );
    }
}
