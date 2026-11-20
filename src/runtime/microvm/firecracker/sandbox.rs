use anyhow::Result;
use parking_lot::RwLock;

use crate::workload::execution::parse_boot_reference;

/// Keeps the default guest's sandbox check separate from workloads pinned to other bundles.
pub(super) struct SandboxSupport {
    default_index: Option<String>,
    unavailable_manifest: RwLock<Option<String>>,
}

impl SandboxSupport {
    /// Starts with no failed check when the daemon loads its configured default bundle.
    pub(super) fn new(default_bundle: Option<&str>) -> Result<Self> {
        let default_index = default_bundle
            .map(parse_boot_reference)
            .transpose()?
            .and_then(|reference| reference.digest().map(str::to_owned));

        Ok(Self {
            default_index,
            unavailable_manifest: RwLock::new(None),
        })
    }

    /// Keeps sandbox placement available until the default guest reports that it cannot enforce it.
    pub(super) fn advertised(&self) -> bool {
        self.unavailable_manifest.read().is_none()
    }

    /// Rejects a known failure early only for the architecture manifest that reported it.
    pub(super) fn allows_manifest(&self, manifest: &str) -> bool {
        self.unavailable_manifest.read().as_deref() != Some(manifest)
    }

    /// Uses only the default index's result to update placement for this worker.
    pub(super) fn record_guest_check(
        &self,
        boot_reference: &str,
        manifest: &str,
        sandbox_ready: bool,
    ) {
        // Saved boot references are digest-pinned. Mirrors of the same index select the same
        // guest manifest on this worker.
        let index = boot_reference.rsplit_once('@').map(|(_, digest)| digest);
        if index.is_some() && index == self.default_index.as_deref() {
            *self.unavailable_manifest.write() = (!sandbox_ready).then(|| manifest.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An older pinned guest cannot withdraw the default guest's contract in either report order.
    #[test]
    fn firecracker_sandbox_ignores_failure_from_an_older_guest() {
        let old_reference = boot_reference("ab");
        let default_reference = boot_reference("cd");
        let support = SandboxSupport::new(Some(&default_reference)).expect("valid default bundle");
        let report_old_failure = || {
            support.record_guest_check(&old_reference, "old-manifest", false);

            assert!(
                support.advertised(),
                "older guest withdrew sandbox placement"
            );
        };

        report_old_failure();
        support.record_guest_check(&default_reference, "default-manifest", true);
        report_old_failure();
    }

    /// An old guest's success cannot restore a contract withdrawn by the default guest.
    #[test]
    fn firecracker_sandbox_keeps_the_default_failure_until_its_guest_passes() {
        let old_reference = boot_reference("ab");
        let default_reference = boot_reference("cd");
        let mirror_reference = default_reference.replace("registry.example", "mirror.example");
        let support = SandboxSupport::new(Some(&default_reference)).expect("valid default bundle");

        support.record_guest_check(&mirror_reference, "default-manifest", false);
        assert!(
            !support.advertised(),
            "the default guest's failure left sandbox placement available"
        );

        support.record_guest_check(&old_reference, "old-manifest", true);
        assert!(
            !support.advertised(),
            "older guest restored sandbox placement"
        );
        assert!(
            !support.allows_manifest("default-manifest"),
            "the default manifest passed launch validation after its failed check"
        );
        assert!(
            support.allows_manifest("old-manifest"),
            "the default failure affected launch validation for a different manifest"
        );

        support.record_guest_check(&default_reference, "default-manifest", true);

        assert!(
            support.advertised(),
            "successful check did not restore placement"
        );
    }

    /// Loading a new default or leaving it unset lets each assigned guest prove enforcement.
    #[test]
    fn firecracker_sandbox_drops_the_failure_when_the_default_changes() {
        let old_reference = boot_reference("ab");
        let new_reference = boot_reference("cd");
        let previous = SandboxSupport::new(Some(&old_reference)).expect("valid old default bundle");

        previous.record_guest_check(&old_reference, "old-manifest", false);
        assert!(
            !previous.advertised(),
            "the old default's failure was not recorded"
        );

        for default_reference in [Some(new_reference.as_str()), None] {
            let support =
                SandboxSupport::new(default_reference).expect("valid worker configuration");
            support.record_guest_check(&old_reference, "old-manifest", false);

            assert!(
                support.advertised(),
                "old failure carried over to the new configuration"
            );
        }
    }

    /// Supplies a distinct immutable index for each guest release used in the placement tests.
    fn boot_reference(byte: &str) -> String {
        let digest = byte.repeat(32);

        format!("registry.example/boot/guest@sha256:{digest}")
    }
}
