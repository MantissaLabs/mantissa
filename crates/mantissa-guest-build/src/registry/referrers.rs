//! Some registries store the signature manifest but do not list it under the
//! signed index. OCI clients then look for attachments under a digest-derived tag.

use anyhow::{Context, Result, ensure};
use oci_client::Reference;
use oci_client::errors::{OciDistributionError, OciErrorCode};
use oci_client::manifest::{ImageIndexEntry, OciImageIndex, OciManifest};

use super::{
    BootRegistry, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE, SIGNATURE_MEDIA_TYPE, index_entry,
    push_manifest,
};

impl BootRegistry {
    /// Makes the uploaded signature discoverable by clients that know only the guest digest.
    /// Leave the registry's own list alone when it already includes this signature.
    pub(super) async fn ensure_signature_listed(&self, manifest: &[u8]) -> Result<()> {
        let signature = index_entry(manifest, MANIFEST_MEDIA_TYPE, SIGNATURE_MEDIA_TYPE)?;
        let listed = self
            .client
            .pull_referrers(&self.reference, Some(SIGNATURE_MEDIA_TYPE))
            .await?;
        let is_signature = |entry: &ImageIndexEntry| entry.digest == signature.digest;

        if listed.manifests.iter().any(is_signature) {
            return Ok(());
        }

        let subject = self
            .reference
            .digest()
            .context("missing guest index digest")?;
        let tag = Reference::with_tag(
            self.reference.registry().to_owned(),
            self.reference.repository().to_owned(),
            subject.replace(':', "-"),
        );

        // Read the complete tag before updating it. The filtered signature list
        // omits other attachments and can hide errors reading the tag.
        let mut index = self.attachment_index(&tag).await?;
        if index.manifests.iter().any(is_signature) {
            return Ok(());
        }

        index.manifests.push(signature);
        let bytes = serde_json::to_vec(&index)?;
        push_manifest(&self.client, &tag, &bytes, INDEX_MEDIA_TYPE).await
    }

    /// Preserves existing attachments when adding a signature. Only a missing
    /// tag allows the publisher to start a new list.
    async fn attachment_index(&self, tag: &Reference) -> Result<OciImageIndex> {
        match self.client.pull_manifest(tag, &self.auth).await {
            Ok((OciManifest::ImageIndex(index), _)) => {
                ensure!(
                    index
                        .media_type
                        .as_deref()
                        .is_none_or(|media| media == INDEX_MEDIA_TYPE),
                    "guest referrers tag must contain an OCI index"
                );
                return Ok(index);
            }
            Ok((OciManifest::Image(_), _)) => {
                anyhow::bail!("guest referrers tag contains an image")
            }
            Err(error) if missing_tag(&error) => {}
            Err(error) => return Err(error.into()),
        }

        Ok(OciImageIndex {
            schema_version: 2,
            media_type: Some(INDEX_MEDIA_TYPE.into()),
            manifests: Vec::new(),
            artifact_type: None,
            annotations: None,
        })
    }
}

/// Distinguishes an absent tag from an unreadable one so a failed lookup
/// cannot erase signatures that another publisher already registered.
fn missing_tag(error: &OciDistributionError) -> bool {
    match error {
        OciDistributionError::ServerError { code: 404, .. } => true,
        OciDistributionError::RegistryError { envelope, .. } => {
            matches!(envelope.errors.as_slice(), [error] if error.code == OciErrorCode::ManifestUnknown)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
