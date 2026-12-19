use mantissa_registry::ManifestReference;
use sigstore_verify::types::DerPublicKey;

use super::{
    BootTrust, ImageError, ImageResult, ImageService, RegistrySession, RegistryUse,
    managed_reference, normalize_boot_reference,
};
use crate::images::config::SignaturePolicy;
use crate::store::replicated::registry_catalog::{
    CatalogError, GuestRelease, MANAGED_GUEST_REPOSITORY,
};

impl ImageService {
    /// Looks up a requested guest version in the configured release repository.
    /// A direct reference must specify the digest of the guest to import.
    pub(crate) async fn open_guest_import_session(
        &self,
        source: &str,
    ) -> ImageResult<(RegistrySession, Option<String>)> {
        if source.contains('@') {
            let pinned = normalize_boot_reference(source)
                .map_err(|error| ImageError::Unsupported(error.to_string()))?;
            if let Some(reference) = managed_reference(&pinned)? {
                return Ok((
                    self.open_managed_registry_session(reference, RegistryUse::Admission)?,
                    None,
                ));
            }

            return Ok((self.open_upstream_import_session(&pinned).await?, None));
        }

        ManifestReference::Tag(source).validate().map_err(|_| {
            ImageError::Unsupported(
                "guest install expects a version or an OCI reference pinned by digest".into(),
            )
        })?;
        let repository = self.runtime.boot_release_repository.as_ref().ok_or_else(|| {
            ImageError::Unsupported("configure runtimes.microvm.boot_release_repository to install a guest by version".into())
        })?;
        let session = self
            .open_upstream_import_session(&format!("{repository}:{source}"))
            .await?;

        Ok((session, Some(source.to_owned())))
    }

    /// Uses the standard guest's registry and namespace for the signed companion.
    /// A previously imported cluster digest stays entirely within the cluster.
    pub(crate) fn nvidia_source(
        &self,
        source: &str,
        digest: mantissa_registry::Digest,
    ) -> ImageResult<String> {
        if source.contains('@') {
            let pinned = normalize_boot_reference(source)
                .map_err(|error| ImageError::Unsupported(error.to_string()))?;
            if let Some(reference) = managed_reference(&pinned)?
                && reference.repository == MANAGED_GUEST_REPOSITORY
            {
                return Ok(reference.pin(digest));
            }

            let (repository, _) = pinned.split_once('@').ok_or_else(|| {
                ImageError::Unsupported("standard guest is missing its digest".into())
            })?;
            return Ok(format!("{repository}-nvidia@{digest}"));
        }

        let repository = self
            .runtime
            .boot_release_repository
            .as_deref()
            .ok_or_else(|| {
                ImageError::Unsupported("guest release repository is unavailable".into())
            })?;
        Ok(format!("{repository}-nvidia@{digest}"))
    }

    /// Checks the imported guest's signature and boot files before the cluster
    /// can select it for new workloads.
    pub(crate) async fn verify_guest_release(
        &self,
        source: &str,
        explicit_key: Option<String>,
    ) -> ImageResult<GuestRelease> {
        let public_key = installation_key(
            &self.runtime.boot_signatures,
            explicit_key.as_deref(),
            option_env!("MANTISSA_GUEST_VERIFICATION_KEY"),
        )
        .map(BootTrust::parse_public_key)
        .transpose()?;

        let trust = self.guest_trust(public_key.as_ref()).await?;
        let session = self.boot_session(source, RegistryUse::Admission).await?;

        // Nodes compare the entire approval. Store one PEM encoding so a trailing
        // newline in a key file cannot conflict with the same key in the binary.
        let approval_key = public_key.map(|key| key.to_pem());
        crate::images::boot::verify_guest_release(&session, &trust, approval_key).await
    }

    /// Gets the approved guest to save with a new microVM workload. Accepted
    /// workloads use the guest reference they already saved.
    pub(crate) fn selected_guest_reference(&self, gpu: bool) -> ImageResult<String> {
        if let Some(catalog) = self.guest_approval_catalog.get() {
            if catalog.recovery_pending() {
                return Err(approval_error(CatalogError::Recovering));
            }
            if let Some(release) = catalog
                .selected_guest_in_active_view()
                .map_err(approval_error)?
            {
                if gpu {
                    let digest = release.nvidia_digest.ok_or_else(|| {
                        ImageError::Unsupported(
                            "install a Firecracker guest release with NVIDIA support to request GPUs".into()
                        )
                    })?;
                    return Ok(format!("cluster://{MANAGED_GUEST_REPOSITORY}@{digest}"));
                }

                return Ok(release.reference());
            }
        }

        #[cfg(any(test, feature = "testkit"))]
        if !gpu && let Some(source) = &self.runtime.boot_bundle {
            return normalize_boot_reference(source)
                .map_err(|error| ImageError::Unsupported(error.to_string()));
        }

        Err(ImageError::Unsupported(
            "no guest is selected. Run mantissa guest install before submitting microVM workloads"
                .into(),
        ))
    }

    /// Find the signer approved for a workload's saved guest digest.
    /// External guests use the node's configured verification policy.
    pub(super) async fn trust_for_boot(&self, source: &str) -> ImageResult<BootTrust> {
        let Some(reference) = managed_reference(source)? else {
            return self.guest_trust(None).await;
        };

        if reference.repository != MANAGED_GUEST_REPOSITORY {
            return Err(ImageError::Verification(
                "guest is outside the managed guest repository".into(),
            ));
        }

        // Firecracker recovers running VMs before the registry can serve pulls.
        // The local catalog already holds the approvals for cached guests.
        let catalog = self
            .guest_approval_catalog
            .get()
            .ok_or_else(|| ImageError::Transport("guest approval catalog is unavailable".into()))?;
        if catalog.recovery_pending() {
            return Err(approval_error(CatalogError::Recovering));
        }

        let digest = reference.digest().map_err(approval_error)?;
        let release = catalog
            .guest_approval_in_active_view(digest)
            .map_err(approval_error)?
            .ok_or_else(|| {
                ImageError::Verification("guest release is not approved in this view".into())
            })?;

        self.trust_for_release(&release).await
    }

    /// Loads the verification policy for a cached guest during startup.
    /// Guests approved in the catalog use the signer recorded for their digest.
    pub(in crate::images) async fn restore_boot_trust(
        &self,
        digest: &str,
    ) -> ImageResult<BootTrust> {
        if let Some(catalog) = self.guest_approval_catalog.get() {
            let digest = digest.parse().map_err(approval_error)?;
            let release = catalog
                .guest_approval_in_active_view(digest)
                .map_err(approval_error)?;
            if let Some(release) = release {
                return self.trust_for_release(&release).await;
            }
        }

        self.guest_trust(None).await
    }

    /// Requires the approved signer even when the node also trusts other keys.
    async fn trust_for_release(&self, release: &GuestRelease) -> ImageResult<BootTrust> {
        let key = release
            .verification_key
            .as_deref()
            .map(BootTrust::parse_public_key)
            .transpose()?;
        let trust = self.guest_trust(key.as_ref()).await?;

        Ok(trust.restrict_to_signer(&release.signer))
    }

    /// Uses the key supplied for this guest, or loads the configured boot signing policy.
    async fn guest_trust(&self, key: Option<&DerPublicKey>) -> ImageResult<BootTrust> {
        if let Some(key) = key {
            return BootTrust::from_public_key(key);
        }

        BootTrust::load(&self.runtime.boot_signatures).await
    }
}

/// Gives an explicit install key priority over the node's signing policy.
/// The bundled key is only a default for nodes without an operator trust policy.
fn installation_key<'a>(
    policy: &SignaturePolicy,
    explicit: Option<&'a str>,
    bundled: Option<&'a str>,
) -> Option<&'a str> {
    if explicit.is_some() {
        return explicit;
    }

    let default_policy = SignaturePolicy {
        required: true,
        ..Default::default()
    };
    if policy != &default_policy {
        return None;
    }

    bundled
}

/// Reports guest approval failures during image preparation.
fn approval_error(error: impl std::fmt::Display) -> ImageError {
    ImageError::Verification(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{ClusterViewId, ClusterViewState};
    use crate::images::fixtures::sign_boot_index;
    use crate::store::replicated::registry_catalog::RegistryCatalog;
    use mantissa_registry::Digest;
    use mantissa_store::database::Database;
    use uuid::Uuid;

    /// Version lookup and mirrors resolve the signed companion by digest.
    /// Reinstalling a managed release must not send requests outside the cluster.
    #[test]
    fn companion_uses_the_same_registry_as_the_standard_guest() -> anyhow::Result<()> {
        let images = ImageService::new(Default::default(), Default::default(), None);
        let standard = Digest::of(b"standard");
        let companion = Digest::of(b"nvidia");

        for (source, expected) in [
            ("1.0.0".to_owned(), "ghcr.io/mantissalabs/guest-nvidia"),
            (
                format!("mirror.example/guest@{standard}"),
                "mirror.example/guest-nvidia",
            ),
            (
                format!("cluster://mantissa/guest@{standard}"),
                "cluster://mantissa/guest",
            ),
        ] {
            let actual = images.nvidia_source(&source, companion)?;
            assert_eq!(
                actual,
                format!("{expected}@{companion}"),
                "wrong companion for {source}"
            );
        }

        Ok(())
    }

    /// A standard-only release cannot supply a GPU. A signed pair switches
    /// together and both digests remain protected from registry cleanup.
    #[tokio::test]
    async fn gpu_resolution_requires_the_selected_companion() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let database = Database::create(directory.path().join("state.redb"))?;
        let view = ClusterViewId::legacy_default();
        let catalog = RegistryCatalog::new(
            &database,
            ClusterViewState::new(view),
            Uuid::new_v4(),
            Default::default(),
        )?;
        let images = ImageService::new(Default::default(), Default::default(), None);
        images.set_guest_approval_catalog(catalog.clone());
        let standard = GuestRelease {
            digest: Digest::of(b"standard only"),
            nvidia_driver: None,
            nvidia_digest: None,
            version: "1.0.0".into(),
            kernel_version: "6.18".into(),
            signer: "test signer".into(),
            verification_key: None,
        };
        catalog.record_guest_release(view, standard.clone()).await?;
        catalog.select_guest(view, standard.digest, true).await?;

        assert_eq!(
            images.selected_guest_reference(false)?,
            standard.reference()
        );
        assert!(images.selected_guest_reference(true).is_err());

        let companion = GuestRelease {
            digest: Digest::of(b"GPU guest"),
            nvidia_driver: Some(mantissa_guest::nvidia::VERSION.into()),
            ..standard.clone()
        };
        let paired = GuestRelease {
            digest: Digest::of(b"standard with companion"),
            nvidia_digest: Some(companion.digest),
            ..standard
        };
        catalog.record_guest_release(view, paired.clone()).await?;
        catalog.select_guest(view, paired.digest, true).await?;
        assert!(
            images.selected_guest_reference(true).is_err(),
            "accepted a missing approval"
        );

        catalog
            .record_guest_release(view, companion.clone())
            .await?;
        assert_eq!(images.selected_guest_reference(false)?, paired.reference());
        assert_eq!(
            images.selected_guest_reference(true)?,
            companion.reference()
        );
        assert_eq!(
            catalog.guest_selection_digests(view)?,
            [paired.digest, companion.digest].into()
        );

        let other_signer = GuestRelease {
            signer: "another signer".into(),
            ..companion
        };
        assert!(!paired.matches_nvidia(&other_signer));

        Ok(())
    }

    /// A surviving VM needs its saved guest approval before the registry starts.
    /// The signed index alone must never authorize a managed guest.
    #[tokio::test]
    async fn guest_approval_is_available_before_registry_startup() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let database = Database::create(directory.path().join("state.redb"))?;
        let view = ClusterViewId::legacy_default();
        let catalog = RegistryCatalog::new(
            &database,
            ClusterViewState::new(view),
            Uuid::new_v4(),
            Default::default(),
        )?;
        let images = ImageService::new(Default::default(), Default::default(), None);
        images.set_guest_approval_catalog(catalog.clone());

        let index = b"cached guest index";
        let key_path = directory.path().join("guest.pub");
        let signature = sign_boot_index(index, &key_path);
        let key = std::fs::read_to_string(key_path)?;
        let public_key = BootTrust::parse_public_key(&key)?;
        let trust = BootTrust::from_public_key(&public_key)?;
        let signer = trust
            .verify_and_identify_signer(index, &signature, None)
            .await?;
        let release = GuestRelease {
            digest: Digest::of(index),
            nvidia_driver: None,
            nvidia_digest: None,
            version: "1.0.0".into(),
            kernel_version: "6.18".into(),
            signer,
            verification_key: Some(key),
        };

        let reference = release.reference();
        catalog.record_guest_release(view, release).await?;

        let approved = images.trust_for_boot(&reference).await?;
        approved.verify(index, &signature, None).await?;

        let other_digest = Digest::of(b"another guest index");
        let unapproved = format!("cluster://{MANAGED_GUEST_REPOSITORY}@{other_digest}");
        assert!(
            matches!(
                images.trust_for_boot(&unapproved).await,
                Err(ImageError::Verification(_))
            ),
            "the saved approval must only authorize its own digest"
        );

        Ok(())
    }

    /// An official release must respect a cluster's custom signer just as a
    /// source build does. An explicit key applies to this installation alone.
    #[test]
    fn bundled_guest_key_never_overrides_operator_trust() {
        let mut policy = crate::config::MicrovmRuntimeConfig::default().boot_signatures;
        let bundled = Some("release key");

        assert_eq!(installation_key(&policy, None, bundled), bundled);
        assert_eq!(installation_key(&policy, None, None), None);

        policy.public_keys.push("operator.pem".into());
        assert_eq!(installation_key(&policy, None, bundled), None);

        let selected = installation_key(&policy, Some("custom key"), bundled);
        assert_eq!(selected, Some("custom key"));
    }
}
