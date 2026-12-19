use std::collections::BTreeSet;
use std::io;

use mantissa_registry::Digest;
use serde::{Deserialize, Serialize};

use super::{CatalogError, RegistryCatalog, Result, Row, RowType};
use crate::cluster::ClusterViewId;

pub(crate) const MANAGED_GUEST_REPOSITORY: &str = "mantissa/guest";
const MAX_PUBLIC_KEY_BYTES: usize = 8192;

/// Stores the signed guest digest and the signer a worker must verify
/// before booting it.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct GuestRelease {
    pub digest: Digest,
    pub nvidia_digest: Option<Digest>,
    pub nvidia_driver: Option<String>,
    pub version: String,
    pub kernel_version: String,
    pub signer: String,
    pub verification_key: Option<String>,
}

impl GuestRelease {
    /// Builds the digest reference used by workloads and registry cleanup.
    pub(crate) fn reference(&self) -> String {
        format!("cluster://{MANAGED_GUEST_REPOSITORY}@{}", self.digest)
    }

    /// A signed reference identifies the exact companion even if a release tag moves.
    pub(crate) fn matches_nvidia(&self, companion: &Self) -> bool {
        self.nvidia_digest == Some(companion.digest)
            && self.nvidia_driver.is_none()
            && companion.nvidia_driver.is_some()
            && companion.nvidia_digest.is_none()
            && self.version == companion.version
            && self.kernel_version == companion.kernel_version
            && self.signer == companion.signer
            && self.verification_key == companion.verification_key
    }

    /// Keeps all approval records within the catalog row limit before they replicate.
    pub(super) fn validate(&self) -> Result<()> {
        if self.nvidia_digest == Some(self.digest)
            || self.nvidia_driver.as_ref().is_some_and(|version| {
                version.is_empty() || version.len() > 32 || self.nvidia_digest.is_some()
            })
        {
            return Err(io::Error::other("invalid NVIDIA guest identity").into());
        }

        for (name, value, maximum) in [
            ("release version", self.version.as_str(), 128),
            ("kernel version", self.kernel_version.as_str(), 128),
            ("signer", self.signer.as_str(), 1024),
        ] {
            if value.is_empty() || value.len() > maximum {
                return Err(io::Error::other(format!("invalid guest {name}")).into());
            }
        }
        if self
            .verification_key
            .as_ref()
            .is_some_and(|key| key.len() > MAX_PUBLIC_KEY_BYTES)
        {
            return Err(io::Error::other("guest public key exceeds its byte limit").into());
        }

        Ok(())
    }
}

impl RegistryCatalog {
    /// Looks up the selected guest in the current view. A split or merge
    /// can change which catalog a cluster member uses.
    pub(crate) fn selected_guest_in_active_view(&self) -> Result<Option<GuestRelease>> {
        self.guest_selection(self.state.view.active_view())
    }

    /// Loads the approval for a saved guest digest from the current view.
    pub(crate) fn guest_approval_in_active_view(
        &self,
        digest: Digest,
    ) -> Result<Option<GuestRelease>> {
        self.guest_release(self.state.view.active_view(), digest)
    }

    /// Returns the selected guest only after its approval has arrived.
    /// Catalog replication can deliver the selection before the approval.
    pub(crate) fn guest_selection(&self, view: ClusterViewId) -> Result<Option<GuestRelease>> {
        let choices = self.saved_guest_selections(view)?;
        let Some(digest) = selected_digest(&choices)? else {
            return Ok(None);
        };

        let Some(release) = self.guest_release(view, digest)? else {
            return Err(io::Error::other("selected guest approval is still syncing").into());
        };

        if release.nvidia_driver.is_some() {
            return Err(CatalogError::GuestConflict);
        }

        if let Some(digest) = release.nvidia_digest {
            let companion = self
                .guest_release(view, digest)?
                .ok_or_else(|| io::Error::other("NVIDIA guest approval is still syncing"))?;
            if !release.matches_nvidia(&companion) {
                return Err(CatalogError::GuestConflict);
            }
        }

        Ok(Some(release))
    }

    /// Lists every saved guest selection for registry cleanup. Conflicting
    /// selections stay protected until an admin resolves them.
    pub(crate) fn guest_selection_digests(&self, view: ClusterViewId) -> Result<BTreeSet<Digest>> {
        let choices = self.saved_guest_selections(view)?;
        let mut protected = BTreeSet::new();
        for (digest, _) in choices {
            protected.insert(digest);

            // During replication a selection can arrive before its signed
            // companion link. Defer cleanup until both digests are known.
            let release = self
                .guest_release(view, digest)?
                .ok_or_else(|| io::Error::other("guest approval is still syncing"))?;
            protected.extend(release.nvidia_digest);
        }

        Ok(protected)
    }

    /// Reads the approved signer for a guest digest. Conflicting approvals
    /// prevent a worker from booting that release.
    pub(crate) fn guest_release(
        &self,
        view: ClusterViewId,
        digest: Digest,
    ) -> Result<Option<GuestRelease>> {
        let partition = self.partition(view)?;
        let key = RowType::GuestRelease.key(&[digest.to_string().as_bytes()]);
        let rows = partition.values(&key)?;
        let mut releases = BTreeSet::new();
        for row in rows {
            let Row::GuestRelease(release) = row else {
                return Err(CatalogError::GuestConflict);
            };
            if release.digest != digest {
                return Err(CatalogError::GuestConflict);
            }
            releases.insert(release);
        }
        if releases.len() > 1 {
            return Err(CatalogError::GuestConflict);
        }

        Ok(releases.pop_first())
    }

    /// Saves the guest approval before the cluster can select it. An existing
    /// approval for the same digest must agree on the signer and release data.
    pub(crate) async fn record_guest_release(
        &self,
        view: ClusterViewId,
        release: GuestRelease,
    ) -> Result<()> {
        release.validate()?;
        let digest = release.digest;
        let partition = self.partition(view)?;
        let row = Row::GuestRelease(release.clone());
        let changed = partition
            .store
            .update_value(&row.key(), |current| current.is_none().then_some(row))
            .await?;
        if changed {
            self.announce(view);
        }
        if self.guest_release(view, digest)?.as_ref() != Some(&release) {
            return Err(CatalogError::GuestConflict);
        }

        Ok(())
    }

    /// Saves a guest as the default for new workloads. A seed only fills an
    /// empty selection. An explicit install can replace the choices seen here.
    pub(crate) async fn select_guest(
        &self,
        view: ClusterViewId,
        digest: Digest,
        explicit: bool,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        let row = Row::GuestSelection { digest, explicit };
        let changed = partition
            .store
            .update_value(&row.key(), |current| {
                let keep_current = current.is_some_and(|choices| {
                    !explicit || choices.as_slice() == std::slice::from_ref(&row)
                });

                (!keep_current).then_some(row)
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Reads all saved selections so an install on another member can be
    /// considered when choosing the default or checking for conflicts.
    fn saved_guest_selections(&self, view: ClusterViewId) -> Result<BTreeSet<(Digest, bool)>> {
        let partition = self.partition(view)?;
        let rows = partition.values(&RowType::GuestSelection.key(&[]))?;
        let mut choices = BTreeSet::new();
        for row in rows {
            let Row::GuestSelection { digest, explicit } = row else {
                return Err(CatalogError::GuestConflict);
            };
            choices.insert((digest, explicit));
        }

        Ok(choices)
    }
}

/// Prefers an explicit install over a seed. A disagreement between explicit
/// installs must be resolved before accepting new microVM workloads.
fn selected_digest(choices: &BTreeSet<(Digest, bool)>) -> Result<Option<Digest>> {
    let mut explicit = choices
        .iter()
        .filter(|(_, explicit)| *explicit)
        .map(|(digest, _)| *digest);
    if let Some(digest) = explicit.next() {
        if explicit.next().is_some() {
            return Err(CatalogError::GuestConflict);
        }
        return Ok(Some(digest));
    }

    Ok(choices.iter().next().map(|(digest, _)| *digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keeps a concurrent seed from taking precedence and blocks conflicting admin choices.
    #[test]
    fn registry_guest_selection_prefers_an_explicit_choice_and_reports_conflicts() {
        let seed = Digest::of(b"development seed");
        let approved = Digest::of(b"administrator release");
        let competing = Digest::of(b"other administrator release");
        let mut choices = BTreeSet::from([(seed, false), (approved, true)]);

        assert_eq!(
            selected_digest(&choices).expect("choose a guest"),
            Some(approved)
        );

        choices.insert((competing, true));

        assert!(
            matches!(selected_digest(&choices), Err(CatalogError::GuestConflict)),
            "new workloads must wait until an administrator resolves the conflict"
        );
    }
}
