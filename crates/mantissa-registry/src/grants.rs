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
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct GrantSpec {
    pub repositories: BTreeSet<String>,
    pub actions: BTreeSet<Action>,
    pub expires_at: u64,
}

impl GrantSpec {
    /// Checks repository syntax and bounds the scope before writing a grant or issuing tokens.
    pub fn validate_scope(&self) -> Result<()> {
        if self.actions.is_empty() {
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

/// Replicates a grant's verifier and policy while keeping the original password private.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct GrantRecord {
    pub spec: GrantSpec,
    pub revoked: bool,
    verifier: [u8; SECRET_BYTES],
}

/// Supplies the latest grant to token validation on every request.
pub trait GrantReader: Send + Sync {
    /// Looks up one grant inside the supplied view.
    fn grant(&self, view: &str, id: Uuid) -> Result<Option<GrantRecord>>;
}

impl GrantRecord {
    /// Checks the grant again on a holder before accepting an ingress request.
    pub fn authorizes(&self, repository: &str, action: Action) -> bool {
        if self.revoked || self.spec.expires_at <= now() {
            return false;
        }

        self.spec.allows(repository, action)
    }

    /// Compares the immutable login policy and verifier when grant updates converge.
    pub fn same_login(&self, other: &Self) -> bool {
        self.spec == other.spec && self.verifier == other.verifier
    }

    /// Generates a password and the durable verifier returned to the grant store.
    pub fn issue(spec: GrantSpec) -> Result<(Uuid, Self, Zeroizing<String>)> {
        spec.validate_scope()?;
        if spec.expires_at <= now() {
            return Err(Error::Grant);
        }

        let id = Uuid::new_v4();
        let mut secret = Zeroizing::new([0; SECRET_BYTES]);
        getrandom::fill(secret.as_mut())
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let record = Self {
            spec,
            revoked: false,
            verifier: Sha256::digest(secret.as_slice()).into(),
        };

        let password = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_slice()));
        Ok((
            id,
            record,
            Zeroizing::new(format!("mnt-reg.{id}.{}", *password)),
        ))
    }
}

impl GrantReader for ContentStore {
    /// Loads the standalone grant record used by registry fixtures and catalog import.
    fn grant(&self, view: &str, id: Uuid) -> Result<Option<GrantRecord>> {
        let read = self.0.database.begin_read()?;
        let table = read.open_table(GRANTS)?;
        let record = table
            .get((view, id.as_bytes()))?
            .map(|bytes| serde_json::from_slice(bytes.value()))
            .transpose()?;

        Ok(record)
    }
}

impl ContentStore {
    /// Saves the verifier before returning the login secret to the administrator once.
    pub fn create_grant(&self, view: &str, spec: GrantSpec) -> Result<(Uuid, Zeroizing<String>)> {
        let (id, record, password) = GrantRecord::issue(spec)?;
        let bytes = serde_json::to_vec(&record)?;
        let write = self.0.database.begin_write()?;
        write
            .open_table(GRANTS)?
            .insert((view, id.as_bytes()), bytes.as_slice())?;
        write.commit()?;

        Ok((id, password))
    }

    /// Lists grants from one cluster view so old credentials stay fenced after a view change.
    pub fn list_grants(&self, view: &str) -> Result<Vec<Grant>> {
        let records = self.grant_records(view)?;

        Ok(records
            .into_iter()
            .map(|(id, record)| Grant {
                id,
                spec: record.spec,
                revoked: record.revoked,
            })
            .collect())
    }

    /// Reads the prior node-local grant rows for one catalog import.
    pub fn grant_records(&self, view: &str) -> Result<Vec<(Uuid, GrantRecord)>> {
        let read = self.0.database.begin_read()?;
        let table = read.open_table(GRANTS)?;
        let mut grants = Vec::new();
        for entry in table.range((view, &[0; 16])..=(view, &[u8::MAX; 16]))? {
            let (id, bytes) = entry?;
            let record: GrantRecord = serde_json::from_slice(bytes.value())?;
            grants.push((Uuid::from_bytes(*id.value().1), record));
        }

        Ok(grants)
    }

    /// Clears the old grant rows after bootstrap commits them to the replicated catalog.
    pub fn clear_imported_grants(&self, view: &str, ids: &[Uuid]) -> Result<()> {
        let write = self.0.database.begin_write()?;
        {
            let mut table = write.open_table(GRANTS)?;
            for id in ids {
                table.remove((view, id.as_bytes()))?;
            }
        }
        write.commit()?;

        Ok(())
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
}

/// Reads current policy for a signed token so outstanding tokens honor revocation.
pub(super) fn active_grant(
    store: &dyn GrantReader,
    view: &str,
    id: Uuid,
) -> Result<Option<GrantSpec>> {
    Ok(active_grant_record(store, view, id)?.map(|record| record.spec))
}

/// Exchanges a password for its saved policy only after checking the stored verifier.
pub(super) fn authenticate_grant(
    store: &dyn GrantReader,
    view: &str,
    password: &str,
) -> Result<Option<(Uuid, GrantSpec)>> {
    let Some((id, secret)) = parse_password(password) else {
        return Ok(None);
    };
    let Some(record) = active_grant_record(store, view, id)? else {
        return Ok(None);
    };

    let verifier: [u8; SECRET_BYTES] = Sha256::digest(secret.as_slice()).into();
    if !bool::from(verifier.ct_eq(&record.verifier)) {
        return Ok(None);
    }

    Ok(Some((id, record.spec)))
}

/// Excludes expired and revoked grants before either login or access-token validation.
fn active_grant_record(
    store: &dyn GrantReader,
    view: &str,
    id: Uuid,
) -> Result<Option<GrantRecord>> {
    Ok(store
        .grant(view, id)?
        .filter(|record| !record.revoked && record.spec.expires_at > now()))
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
