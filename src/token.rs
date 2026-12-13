use async_trait::async_trait;
use data_encoding::Specification;
use getrandom::getrandom;
use mantissa_store::database::Database;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{io, sync::Arc};
use tokio::sync::{Mutex, RwLock};

use crate::store::local::LocalTokenStore;

const TOKEN_PREFIX: &str = "MNTISA-1-";

#[derive(Clone, Default)]
pub struct TokenStoreInMemory {
    inner: Arc<RwLock<String>>,
}

impl TokenStoreInMemory {
    /// Initialize with an optional existing token. `None`/empty means no valid token yet.
    pub fn new(initial: Option<String>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial.unwrap_or_default())),
        }
    }

    /// Generate a brand-new token `MNTISA-1-<base32lower_nopad>` and store it.
    pub async fn generate(&self) -> io::Result<String> {
        let token = generate_token()?;
        *self.inner.write().await = token.clone();
        Ok(token)
    }

    /// Rotate to a new token (alias of `generate`).
    pub async fn rotate(&self) -> io::Result<String> {
        self.generate().await
    }

    /// Replace the current token with `token`.
    #[allow(dead_code)]
    pub async fn set(&self, token: &str) {
        *self.inner.write().await = token.to_string();
    }

    /// Current token if set.
    pub async fn current(&self) -> Option<String> {
        let s = self.inner.read().await.clone();
        if s.is_empty() { None } else { Some(s) }
    }

    /// Validate a candidate token against the current one.
    pub async fn matches(&self, candidate: &str) -> bool {
        let cur = self.inner.read().await.clone();
        !cur.is_empty() && cur == candidate
    }
}

/// Produce `MNTISA-1-<longtoken>` where `<longtoken>` is base32 (lowercase, no padding).
fn generate_token() -> io::Result<String> {
    let mut bytes = [0u8; 48];
    getrandom(&mut bytes)?;

    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.padding = None;
    let enc = spec
        .encoding()
        .map_err(|error| io::Error::other(format!("invalid token encoding: {error}")))?;

    let encoded = enc.encode(&bytes);
    Ok(format!("{TOKEN_PREFIX}{encoded}"))
}

/// Optional format check (lowercase base32, no padding).
pub fn is_valid_format(token: &str) -> bool {
    if !token.starts_with(TOKEN_PREFIX) {
        return false;
    }
    let rest = &token[TOKEN_PREFIX.len()..];
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

#[derive(Clone)]
pub struct TokenStore {
    database: Arc<Database>,
    local_store: LocalTokenStore,
    in_memory: TokenStoreInMemory,
    cached_database_generation: Arc<AtomicU64>,
    token_update_lock: Arc<Mutex<()>>,
}

impl TokenStore {
    /// Load from `redb`. If empty or invalid, generate a fresh token and persist it.
    pub fn load(database: Arc<Database>) -> io::Result<Self> {
        let local_store = LocalTokenStore::new(database.clone())?;
        let generation = database.generation();
        let token = match local_store.read()? {
            Some(saved) if is_valid_format(&saved) => saved,
            _ => {
                // We are inside token.rs so we can call the private generator directly.
                let fresh = generate_token()?;
                local_store.write(&fresh)?;
                fresh
            }
        };
        let in_memory = TokenStoreInMemory::new(Some(token));
        Ok(Self {
            cached_database_generation: Arc::new(AtomicU64::new(generation)),
            token_update_lock: Arc::new(Mutex::new(())),
            database,
            local_store,
            in_memory,
        })
    }

    /// Returns the join token only after its cache agrees with the recovered database.
    pub async fn current_token(&self) -> io::Result<String> {
        self.refresh_cached_token().await?;
        self.in_memory.current().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "persisted join token is missing")
        })
    }

    /// Rotate, persist, and return the new token.
    pub async fn rotate_and_persist(&self) -> io::Result<String> {
        let new_token = generate_token()?;
        self.persist_token(&new_token).await?;
        Ok(new_token)
    }

    /// Replace the token with `token` and persist it.
    #[allow(dead_code)]
    pub async fn set_and_persist(&self, token: &str) -> io::Result<()> {
        self.persist_token(token).await?;
        Ok(())
    }

    /// Persists rotation before publishing it and leaves cancelled or failed updates uncached.
    async fn persist_token(&self, token: &str) -> io::Result<()> {
        let _token_guard = self.token_update_lock.lock().await;
        self.database.recover().await.map_err(io::Error::other)?;
        let generation = self.database.generation();
        self.cached_database_generation.store(0, Ordering::Release);
        self.local_store.write(token)?;
        self.in_memory.set(token).await;
        self.cached_database_generation
            .store(generation, Ordering::Release);
        Ok(())
    }

    /// Reloads tokens after database recovery or an interrupted rotation before authentication.
    async fn refresh_cached_token(&self) -> io::Result<()> {
        if self.cached_database_generation.load(Ordering::Acquire) == self.database.generation() {
            return Ok(());
        }
        let _token_guard = self.token_update_lock.lock().await;
        if self.cached_database_generation.load(Ordering::Acquire) == self.database.generation() {
            return Ok(());
        }
        self.database.recover().await.map_err(io::Error::other)?;
        let generation = self.database.generation();
        let token = self.local_store.read()?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "persisted join token is missing")
        })?;
        if !is_valid_format(&token) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid persisted join token",
            ));
        }

        self.in_memory.set(&token).await;
        self.cached_database_generation
            .store(generation, Ordering::Release);
        Ok(())
    }

    /// Rejects join authentication if recovery cannot establish the current durable token.
    pub async fn matches(&self, presented: &str) -> bool {
        if let Err(error) = self.refresh_cached_token().await {
            tracing::warn!(target: "store", %error, "join token validation waits for state database recovery");
            return false;
        }
        self.in_memory.matches(presented).await
    }
}

#[async_trait(?Send)]
impl mantissa_net::noise::NoisePskProvider for TokenStore {
    /// Derive the active Noise PSK from the current join token.
    async fn psk(&self) -> io::Result<[u8; 32]> {
        let token = self.current_token().await?;
        mantissa_net::noise::derive_psk_from_token(&token)
    }
}

#[cfg(test)]
mod tests {
    use crate::{store::local::LocalTokenStore, token::TokenStore};
    use mantissa_store::database::Database;
    use std::sync::Arc;
    use tempfile::tempdir;

    /// Cancelled rotation must reload the committed token before the next authentication check.
    #[tokio::test]
    async fn cancelled_rotation_reloads_the_persisted_token() {
        let directory = tempdir().unwrap();
        let database = Arc::new(Database::create(directory.path().join("state.redb")).unwrap());
        let store = TokenStore::load(database.clone()).unwrap();
        let previous = store.current_token().await.unwrap();
        let cached = store.in_memory.inner.read().await;
        let mut rotation = Box::pin(store.rotate_and_persist());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());

        assert!(std::future::Future::poll(rotation.as_mut(), &mut context).is_pending());
        let persisted = LocalTokenStore::new(database)
            .unwrap()
            .read()
            .unwrap()
            .unwrap();
        assert!(persisted != previous);
        drop(rotation);
        drop(cached);

        assert!(store.current_token().await.unwrap() == persisted);
        assert!(store.matches(&persisted).await);
        assert!(!store.matches(&previous).await);
    }

    #[test]
    fn local_token_store_roundtrip() {
        let temp_directory = tempdir().unwrap();
        let db_path = temp_directory.path().join("state.redb");
        let database = Arc::new(Database::create(db_path).unwrap());
        let store = LocalTokenStore::new(database).expect("open");
        assert!(store.read().unwrap().is_none());
        store.write("MNTISA-1-abc234").unwrap();
        assert_eq!(store.read().unwrap().as_deref(), Some("MNTISA-1-abc234"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn token_store_persistent_survives_restart_and_rotates() {
        let temp_directory = tempdir().unwrap();
        let db_path = temp_directory.path().join("state.redb");

        let token_a;
        let token_rotated;

        // First boot.
        {
            let database = Arc::new(Database::create(&db_path).unwrap());
            let persistent_a = TokenStore::load(database.clone()).unwrap();
            token_a = persistent_a.current_token().await.unwrap();
        }

        // "Restart"
        {
            let database_reopen = Arc::new(Database::create(&db_path).unwrap());

            let persistent_b = TokenStore::load(database_reopen).unwrap();
            let token_b = persistent_b.current_token().await.unwrap();

            // Assert tokens are equal.
            assert_eq!(token_a, token_b, "token must be stable across restart");

            // rotate
            token_rotated = persistent_b.rotate_and_persist().await.unwrap();
        }

        // restart again → must see rotated value
        let database_third = Arc::new(Database::create(&db_path).unwrap());
        let persistent_c = TokenStore::load(database_third).unwrap();
        let token_c = persistent_c.current_token().await.unwrap();
        assert_eq!(token_c, token_rotated);
    }
}
