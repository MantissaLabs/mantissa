use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{Error, Result};

pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_DESCRIPTORS: usize = 4096;
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// A digest verified or expected by the registry. Only SHA-256 names enter file paths.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest(pub(crate) [u8; 32]);

impl Digest {
    /// Addresses exactly these bytes in the content store.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

impl FromStr for Digest {
    type Err = Error;

    /// Accepts the canonical spelling so every digest has a single on-disk identity.
    fn from_str(value: &str) -> Result<Self> {
        let hex = value.strip_prefix("sha256:").ok_or(Error::Digest)?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err(Error::Digest);
        }

        let mut hash = [0; 32];
        hex::decode_to_slice(hex, &mut hash).map_err(|_| Error::Digest)?;

        Ok(Self(hash))
    }
}

impl fmt::Display for Digest {
    /// Uses the OCI spelling returned by publication and lookup operations.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sha256:{}", hex::encode(self.0))
    }
}

impl Serialize for Digest {
    /// Encodes the canonical digest string in OCI descriptors.
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Digest {
    /// Decodes the same canonical digest accepted at the registry boundary.
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(input)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// A repository-local manifest lookup or publication name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestReference<'a> {
    Digest(Digest),
    Tag(&'a str),
}

impl ManifestReference<'_> {
    /// Checks tags before they can enter a durable repository index.
    pub fn validate(self) -> Result<()> {
        if let Self::Tag(tag) = self {
            let mut bytes = tag.bytes();
            let first = bytes
                .next()
                .filter(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
            if first.is_none()
                || tag.len() > 128
                || !bytes
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                return Err(Error::Tag);
            }
        }

        Ok(())
    }
}

/// Only descriptor fields that the local graph needs. The original document carries the rest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

impl Descriptor {
    /// Rejects references the local content store could never resolve.
    fn validate(&self) -> Result<()> {
        self.digest.parse::<Digest>()?;
        if self.media_type.is_empty() {
            return Err(Error::Manifest("descriptor has no media type"));
        }

        Ok(())
    }
}

/// Repository-specific metadata derived from a manifest without re-encoding its content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestMetadata {
    pub media_type: String,
    pub artifact_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
    pub config: Option<Descriptor>,
    pub layers: Vec<Descriptor>,
    pub manifests: Vec<Descriptor>,
    pub subject: Option<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestDocument {
    schema_version: u8,
    media_type: Option<String>,
    artifact_type: Option<String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    config: Option<Descriptor>,
    layers: Option<Vec<Descriptor>>,
    manifests: Option<Vec<Descriptor>>,
    subject: Option<Descriptor>,
}

impl ManifestMetadata {
    /// Visits every descriptor that keeps repository content available to this manifest.
    pub fn descriptors(&self) -> impl Iterator<Item = &Descriptor> {
        self.config
            .iter()
            .chain(&self.layers)
            .chain(&self.manifests)
            .chain(&self.subject)
    }

    /// Extracts a bounded graph while preserving blob and artifact media types verbatim.
    pub(crate) fn parse(media_type: &str, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Manifest("document exceeds its byte limit"));
        }

        let document: ManifestDocument = serde_json::from_slice(bytes)
            .map_err(|_| Error::Manifest("invalid JSON or descriptor fields"))?;
        if document.schema_version != 2
            || document
                .media_type
                .as_deref()
                .is_some_and(|value| value != media_type)
        {
            return Err(Error::Manifest(
                "schema or media type differs from the request",
            ));
        }

        match media_type {
            OCI_MANIFEST | DOCKER_MANIFEST
                if document.config.is_some()
                    && document.layers.is_some()
                    && document.manifests.is_none() => {}
            OCI_INDEX | DOCKER_INDEX
                if document.manifests.is_some()
                    && document.config.is_none()
                    && document.layers.is_none() => {}
            _ => {
                return Err(Error::Manifest(
                    "unsupported media type or descriptor layout",
                ));
            }
        }

        let layers = document.layers.unwrap_or_default();
        let manifests = document.manifests.unwrap_or_default();
        if layers.len() + manifests.len() > MAX_DESCRIPTORS {
            return Err(Error::Manifest("too many child descriptors"));
        }

        for descriptor in document
            .config
            .iter()
            .chain(&layers)
            .chain(&manifests)
            .chain(&document.subject)
        {
            descriptor.validate()?;
        }

        Ok(Self {
            media_type: media_type.into(),
            artifact_type: document.artifact_type,
            annotations: document.annotations,
            config: document.config,
            layers,
            manifests,
            subject: document.subject,
        })
    }
}

/// One attached artifact in its subject's repository.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Referrer {
    pub digest: Digest,
    pub size: u64,
    pub media_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
}

/// Enforces the OCI repository grammar before any metadata or quota lookup.
pub fn validate_repository(repository: &str) -> Result<()> {
    if repository.len() > 255 || !repository.split('/').all(valid_component) {
        return Err(Error::Repository);
    }

    Ok(())
}

/// Checks each repository component and the separators allowed between names.
fn valid_component(component: &str) -> bool {
    let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut bytes = component.as_bytes();
    loop {
        let name_length = bytes.iter().take_while(|byte| alphanumeric(byte)).count();
        if name_length == 0 {
            return false;
        }

        bytes = &bytes[name_length..];
        bytes = match bytes {
            [] => return true,
            [b'_', b'_', rest @ ..] | [b'.' | b'_', rest @ ..] => rest,
            [b'-', ..] => &bytes[bytes.iter().take_while(|&&byte| byte == b'-').count()..],
            _ => return false,
        };
    }
}
