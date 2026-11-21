use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::pkcs8::EncodePrivateKey;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use mantissa_registry::{Error, UPLOAD_LIFETIME_SECS};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::RegistryCluster;
use crate::cluster::ClusterViewId;

const UPLOAD_TYPE: &str = "mantissa-registry-upload+jwt";

/// Contains the owner and local upload session selected by a signed continuation URL.
#[derive(Serialize, Deserialize)]
pub(super) struct UploadTicket {
    pub owner: Uuid,
    pub session: Uuid,
    repository: String,
    view: ClusterViewId,
    exp: u64,
}

impl RegistryCluster {
    /// Signs an upload locator that can be verified by any member in the current view.
    pub(super) fn sign_upload(
        &self,
        view: ClusterViewId,
        repository: &str,
        session: Uuid,
    ) -> mantissa_registry::Result<String> {
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs()
            .saturating_add(UPLOAD_LIFETIME_SECS);
        let ticket = UploadTicket {
            owner: self.state.node,
            session,
            repository: repository.to_owned(),
            view,
            exp: expires,
        };
        let key = self
            .state
            .signing_key
            .to_pkcs8_der()
            .map_err(io::Error::other)?;
        let key = EncodingKey::from_ed_der(key.as_bytes());
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(UPLOAD_TYPE.into());
        header.kid = Some(self.state.node.to_string());

        Ok(jsonwebtoken::encode(&header, &ticket, &key).map_err(io::Error::other)?)
    }

    /// Fences upload locators to their active view, repository, owner and expiry.
    pub(super) fn open_upload_ticket(
        &self,
        encoded: &str,
        view: ClusterViewId,
        repository: &str,
    ) -> mantissa_registry::Result<UploadTicket> {
        if encoded.len() > 2048 {
            return Err(Error::UploadUnknown);
        }

        let header = jsonwebtoken::decode_header(encoded).map_err(|_| Error::UploadUnknown)?;
        if header.typ.as_deref() != Some(UPLOAD_TYPE) {
            return Err(Error::UploadUnknown);
        }

        let owner = header
            .kid
            .and_then(|value| value.parse::<Uuid>().ok())
            .ok_or(Error::UploadUnknown)?;
        let key = if owner == self.state.node {
            self.state.signing_key.verifying_key().to_bytes()
        } else {
            self.member(view, owner)
                .map_err(|_| Error::UploadUnknown)?
                .signing_pub
        };
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = 0;
        let ticket = jsonwebtoken::decode::<UploadTicket>(
            encoded,
            &DecodingKey::from_ed_der(&key),
            &validation,
        )
        .map_err(|_| Error::UploadUnknown)?
        .claims;
        if ticket.owner != owner || ticket.view != view || ticket.repository != repository {
            return Err(Error::UploadUnknown);
        }

        Ok(ticket)
    }
}
