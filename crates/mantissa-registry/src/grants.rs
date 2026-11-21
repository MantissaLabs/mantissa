use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Action, ContentStore, Error, Result, manifest::validate_repository};

pub(super) const GRANTS: TableDefinition<(&str, &[u8; 16]), &[u8]> =
    TableDefinition::new("registry_grants");
pub(super) const MAX_REPOSITORIES: usize = 32;
const SECRET_BYTES: usize = 32;

/// Limits a registry login to an exact set of repositories, actions and an absolute expiry.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GrantSpec {
    pub repositories: BTreeSet<String>,
    pub actions: BTreeSet<Action>,
    pub expires_at: u64,
}

impl GrantSpec {
    /// Checks repository syntax and bounds the scope before writing a grant or issuing tokens.
    fn validate(&self) -> Result<()> {
        if self.expires_at <= now() || self.actions.is_empty() {
            return Err(Error::Grant);
        }
        if self.repositories.is_empty() || self.repositories.len() > MAX_REPOSITORIES {
            return Err(Error::Grant);
        }

        for repository in &self.repositories {
            validate_repository(repository)?;
        }

        Ok(())
    }

    /// Tests an exact repository name so a grant for one image cannot cover its neighbors.
    pub(super) fn allows(&self, repository: &str, action: Action) -> bool {
        self.repositories.contains(repository) && self.actions.contains(&action)
    }
}

/// Exposes grant state to local administrators without the login verifier.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Grant {
    pub id: Uuid,
    pub spec: GrantSpec,
    pub revoked: bool,
}

#[derive(Deserialize, Serialize)]
struct GrantRecord {
    spec: GrantSpec,
    revoked: bool,
    verifier: [u8; SECRET_BYTES],
}

impl ContentStore {
    /// Saves the verifier before returning the login secret to the administrator once.
    pub fn create_grant(&self, view: &str, spec: GrantSpec) -> Result<(Uuid, Zeroizing<String>)> {
        spec.validate()?;

        let id = Uuid::new_v4();
        let mut secret = Zeroizing::new([0; SECRET_BYTES]);
        getrandom::fill(secret.as_mut())
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let record = GrantRecord {
            spec,
            revoked: false,
            verifier: Sha256::digest(secret.as_slice()).into(),
        };
        let bytes = serde_json::to_vec(&record)?;
        let write = self.0.database.begin_write()?;
        write
            .open_table(GRANTS)?
            .insert((view, id.as_bytes()), bytes.as_slice())?;
        write.commit()?;

        let password = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_slice()));
        Ok((id, Zeroizing::new(format!("mnt-reg.{id}.{}", *password))))
    }

    /// Lists grants from one cluster view so old credentials stay fenced after a view change.
    pub fn list_grants(&self, view: &str) -> Result<Vec<Grant>> {
        let read = self.0.database.begin_read()?;
        let table = read.open_table(GRANTS)?;
        let mut grants = Vec::new();
        for entry in table.range((view, &[0; 16])..=(view, &[u8::MAX; 16]))? {
            let (id, bytes) = entry?;
            let record: GrantRecord = serde_json::from_slice(bytes.value())?;
            grants.push(Grant {
                id: Uuid::from_bytes(*id.value().1),
                spec: record.spec,
                revoked: record.revoked,
            });
        }

        Ok(grants)
    }

    /// Revokes a grant atomically so requests and repeated revocations see durable state.
    pub fn revoke_grant(&self, view: &str, id: Uuid) -> Result<bool> {
        let write = self.0.database.begin_write()?;
        {
            let mut table = write.open_table(GRANTS)?;
            let key = (view, id.as_bytes());
            let Some(mut record) = table
                .get(key)?
                .map(|bytes| serde_json::from_slice::<GrantRecord>(bytes.value()))
                .transpose()?
            else {
                return Ok(false);
            };

            record.revoked = true;
            let bytes = serde_json::to_vec(&record)?;
            table.insert(key, bytes.as_slice())?;
        }
        write.commit()?;

        Ok(true)
    }

    /// Reads the current grant during each request so outstanding tokens honor revocation.
    pub(super) fn active_grant(&self, view: &str, id: Uuid) -> Result<Option<GrantSpec>> {
        Ok(self
            .active_grant_record(view, id)?
            .map(|record| record.spec))
    }

    /// Exchanges a password for its saved policy only after checking the stored verifier.
    pub(super) fn authenticate_grant(
        &self,
        view: &str,
        password: &str,
    ) -> Result<Option<(Uuid, GrantSpec)>> {
        let Some((id, secret)) = parse_password(password) else {
            return Ok(None);
        };
        let Some(record) = self.active_grant_record(view, id)? else {
            return Ok(None);
        };

        let verifier: [u8; SECRET_BYTES] = Sha256::digest(secret.as_slice()).into();
        if !bool::from(verifier.ct_eq(&record.verifier)) {
            return Ok(None);
        }

        Ok(Some((id, record.spec)))
    }

    /// Excludes expired and revoked grants before either login or access-token validation.
    fn active_grant_record(&self, view: &str, id: Uuid) -> Result<Option<GrantRecord>> {
        let read = self.0.database.begin_read()?;
        let table = read.open_table(GRANTS)?;
        let record = table
            .get((view, id.as_bytes()))?
            .map(|bytes| serde_json::from_slice::<GrantRecord>(bytes.value()))
            .transpose()?;

        Ok(record.filter(|record| !record.revoked && record.spec.expires_at > now()))
    }
}

/// Decodes the grant locator and secret without retaining the plaintext outside authentication.
fn parse_password(password: &str) -> Option<(Uuid, Zeroizing<[u8; SECRET_BYTES]>)> {
    let (id, secret) = password.strip_prefix("mnt-reg.")?.split_once('.')?;
    let id = Uuid::parse_str(id).ok()?;
    let mut bytes = Zeroizing::new([0; SECRET_BYTES]);
    let length = URL_SAFE_NO_PAD.decode_slice(secret, bytes.as_mut()).ok()?;
    if length != SECRET_BYTES {
        return None;
    }

    Some((id, bytes))
}

/// Uses Unix seconds for durable grant expiry and standard JWT timestamps.
pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
