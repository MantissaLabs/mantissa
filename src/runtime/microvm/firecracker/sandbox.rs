use parking_lot::RwLock;

/// Records whether this worker's selected guest can enforce sandbox policy.
#[derive(Default)]
pub(super) struct SandboxSupport {
    failure: RwLock<Option<GuestSandboxFailure>>,
}

/// Identifies the guest release and architecture build that failed sandbox checks.
struct GuestSandboxFailure {
    index_digest: String,
    manifest_digest: String,
}

impl SandboxSupport {
    /// Lets the scheduler offer sandboxed workloads on this worker unless
    /// its selected guest reported that it could not enforce the policy.
    pub(super) fn can_schedule_sandboxed_workloads(
        &self,
        selected: impl FnOnce() -> Option<String>,
    ) -> bool {
        let failure = self.failure.read();
        let Some(failure) = failure.as_ref() else {
            return true;
        };
        let selected = selected();

        selected.as_deref().and_then(guest_index_digest) != Some(failure.index_digest.as_str())
    }

    /// Rejects a sandboxed launch if this guest build failed to enforce its policy.
    pub(super) fn allows_sandbox_for_guest_build(&self, manifest_digest: &str) -> bool {
        self.failure
            .read()
            .as_ref()
            .is_none_or(|failure| failure.manifest_digest != manifest_digest)
    }

    /// Records the result for the selected guest. Older guests can still
    /// be running, and their results must not change scheduling for new work.
    pub(super) fn record_guest_check(
        &self,
        selected: Option<&str>,
        boot_reference: &str,
        manifest: &str,
        sandbox_ready: bool,
    ) {
        let Some(index) = guest_index_digest(boot_reference) else {
            return;
        };
        if selected.and_then(guest_index_digest) != Some(index) {
            return;
        }

        *self.failure.write() = (!sandbox_ready).then(|| GuestSandboxFailure {
            index_digest: index.to_owned(),
            manifest_digest: manifest.to_owned(),
        });
    }
}

/// Extracts the digest so the scheduler recognizes the same guest release
/// regardless of which repository supplied it.
fn guest_index_digest(reference: &str) -> Option<&str> {
    reference.rsplit_once('@').map(|(_, digest)| digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed check from an older guest leaves the selected guest schedulable.
    #[test]
    fn firecracker_sandbox_ignores_failure_from_an_older_guest() {
        let old_reference = boot_reference("ab");
        let default_reference = boot_reference("cd");
        let support = SandboxSupport::default();
        let report_old_failure = || {
            support.record_guest_check(
                Some(&default_reference),
                &old_reference,
                "old-manifest",
                false,
            );

            assert!(
                support.can_schedule_sandboxed_workloads(|| Some(default_reference.clone())),
                "older guest withdrew sandbox placement"
            );
        };

        report_old_failure();
        support.record_guest_check(
            Some(&default_reference),
            &default_reference,
            "default-manifest",
            true,
        );
        report_old_failure();
    }

    /// A passing check from an older guest cannot clear the selected guest's failure.
    #[test]
    fn firecracker_sandbox_keeps_the_default_failure_until_its_guest_passes() {
        let old_reference = boot_reference("ab");
        let default_reference = boot_reference("cd");
        let mirror_reference = default_reference.replace("registry.example", "mirror.example");
        let support = SandboxSupport::default();

        support.record_guest_check(
            Some(&default_reference),
            &mirror_reference,
            "default-manifest",
            false,
        );
        assert!(
            !support.can_schedule_sandboxed_workloads(|| Some(default_reference.clone())),
            "the default guest's failure left sandbox placement available"
        );

        support.record_guest_check(
            Some(&default_reference),
            &old_reference,
            "old-manifest",
            true,
        );
        assert!(
            !support.can_schedule_sandboxed_workloads(|| Some(default_reference.clone())),
            "older guest restored sandbox placement"
        );
        assert!(
            !support.allows_sandbox_for_guest_build("default-manifest"),
            "the default manifest passed launch validation after its failed check"
        );
        assert!(
            support.allows_sandbox_for_guest_build("old-manifest"),
            "the default failure affected launch validation for a different manifest"
        );

        support.record_guest_check(
            Some(&default_reference),
            &default_reference,
            "default-manifest",
            true,
        );

        assert!(
            support.can_schedule_sandboxed_workloads(|| Some(default_reference.clone())),
            "successful check did not restore placement"
        );
    }

    /// Sandbox scheduling resumes when the operator selects a different guest.
    #[test]
    fn firecracker_sandbox_drops_the_failure_when_the_default_changes() {
        let old_reference = boot_reference("ab");
        let new_reference = boot_reference("cd");
        let support = SandboxSupport::default();

        support.record_guest_check(Some(&old_reference), &old_reference, "old-manifest", false);

        assert!(
            !support.can_schedule_sandboxed_workloads(|| Some(old_reference.clone())),
            "the old default's failure was not recorded"
        );
        assert!(
            support.can_schedule_sandboxed_workloads(|| Some(new_reference)),
            "the failure carried over to the new guest"
        );
    }

    /// Supplies a distinct immutable index for each guest release used in the placement tests.
    fn boot_reference(byte: &str) -> String {
        let digest = byte.repeat(32);

        format!("registry.example/boot/guest@sha256:{digest}")
    }
}
