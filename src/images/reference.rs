use anyhow::{Context, Result};
use mantissa_registry::{ManifestReference, validate_repository};
use oci_client::Reference;

const CLUSTER_SCHEME: &str = "cluster://";
const INTERNAL_REGISTRY: &str = "mantissa.invalid";

/// A `cluster://` reference identifies an image by repository and tag or digest.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ManagedReference<'a> {
    pub repository: &'a str,
    pub manifest: ManifestReference<'a>,
}

impl<'a> ManagedReference<'a> {
    /// Parses the repository and tag or digest for the Mantissa registry.
    pub(crate) fn parse(source: &'a str) -> Result<Option<Self>> {
        let Some(path) = source.strip_prefix(CLUSTER_SCHEME) else {
            return Ok(None);
        };
        let (repository, manifest) = if let Some((repository, digest)) = path.split_once('@') {
            (repository, ManifestReference::Digest(digest.parse()?))
        } else {
            let (repository, tag) = path.rsplit_once(':').unwrap_or((path, "latest"));
            (repository, ManifestReference::Tag(tag))
        };
        validate_repository(repository)?;
        manifest.validate()?;

        Ok(Some(Self {
            repository,
            manifest,
        }))
    }

    /// Protect both tags and digests before using the daemon's registry access.
    pub(crate) fn is_snapshot_repository(self) -> bool {
        crate::server::registry_cluster::is_snapshot_repository(self.repository)
    }

    /// Builds the digest reference a workload keeps after its image has been resolved.
    pub(crate) fn pin(self, digest: impl std::fmt::Display) -> String {
        format!("{CLUSTER_SCHEME}{}@{digest}", self.repository)
    }

    /// Gives the OCI client a placeholder hostname to construct requests.
    /// Mantissa sends those requests to its own peers.
    pub(super) fn with_internal_registry_address(self) -> Reference {
        self.at_registry(INTERNAL_REGISTRY)
    }

    /// Builds an OCI reference to the same image on the given registry address.
    /// Docker uses this to pull from the worker's HTTPS listener.
    pub(crate) fn at_registry(self, authority: &str) -> Reference {
        match self.manifest {
            ManifestReference::Tag(tag) => Reference::with_tag(
                authority.to_owned(),
                self.repository.to_owned(),
                tag.to_owned(),
            ),
            ManifestReference::Digest(digest) => Reference::with_digest(
                authority.to_owned(),
                self.repository.to_owned(),
                digest.to_string(),
            ),
        }
    }

    /// Requires a digest so a saved workload can start even if a tag changes.
    pub(crate) fn digest(self) -> Result<mantissa_registry::Digest> {
        let ManifestReference::Digest(digest) = self.manifest else {
            return Err(anyhow::anyhow!(
                "cluster image reference must include a digest"
            ));
        };

        Ok(digest)
    }
}

/// Gets the signed guest index digest from a saved registry reference.
pub(crate) fn boot_reference_digest(source: &str) -> Result<String> {
    if let Some(managed) = ManagedReference::parse(source)? {
        return Ok(managed.digest()?.to_string());
    }
    let reference: Reference = source
        .parse()
        .context("invalid OCI boot bundle reference")?;
    reference
        .digest()
        .map(str::to_owned)
        .context("boot bundle reference must be pinned by SHA-256 digest")
}
