use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use mantissa_registry::{Digest, Result};
use mantissa_store::database::Database;
use oci_client::Reference;
use serde::{Deserialize, Serialize};

use crate::agents::types::AgentRecordValue;
use crate::store::replicated::agents::AgentStore;
use crate::store::replicated::jobs::JobStore;
use crate::store::replicated::services::ServiceStore;
use crate::store::replicated::workloads::WorkloadStore;
use crate::workload::execution::ResolvedExecution;
use crate::workload::model::{WorkloadPhase, select_removed_task_epoch};
use crate::workload::types::ExecutionSpec;

/// Identifies a retirement even when several repositories share the same bytes.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(in crate::server) struct RetiredImage {
    pub repository: String,
    pub digest: Digest,
}

/// Reads the same durable workload and guest choices used by admission and retries.
#[derive(Clone)]
pub(in crate::server) struct RetirementReferences {
    pub database: Arc<Database>,
    pub workloads: WorkloadStore,
    pub services: ServiceStore,
    pub jobs: JobStore,
    pub agents: AgentStore,
    pub approved_guest: Option<String>,
}

impl RetirementReferences {
    /// Finds the retiring digests still named by saved execution records on this node.
    pub(super) fn in_use(&self, images: &BTreeSet<RetiredImage>) -> Result<BTreeSet<RetiredImage>> {
        let mut references = ReferenceCheck::new(images);
        let read = self.database.begin_read().map_err(io::Error::other)?;

        if let Some(guest) = &self.approved_guest {
            references.match_reference(guest, None, std::iter::empty());
        }

        self.workloads
            .for_each_snapshot_in(&read, |_, snapshot| {
                let values = snapshot.as_slice();
                let removed_through = select_removed_task_epoch(values);
                for workload in values.iter().filter_map(|value| value.workload()) {
                    if removed_through.is_some_and(|epoch| workload.task_epoch <= epoch) {
                        continue;
                    }

                    // An agent cannot restart a finished workload. Its session
                    // and run records below retain the image until deletion.
                    if workload.agent_run_owner().is_some()
                        && workload.restart_policy.is_none()
                        && matches!(
                            workload.state,
                            WorkloadPhase::Stopped
                                | WorkloadPhase::Failed
                                | WorkloadPhase::Exited(_)
                        )
                    {
                        continue;
                    }

                    references
                        .match_execution(&workload.image, workload.resolved_execution.as_ref());
                }
            })
            .map_err(io::Error::other)?;

        self.services
            .for_each_snapshot_in(&read, |_, snapshot| {
                for service in snapshot.as_slice() {
                    for template in &service.task_templates {
                        references.match_spec(&template.execution);
                    }
                    if let Some(previous) = &service.previous_generation {
                        for template in &previous.task_templates {
                            references.match_spec(&template.execution);
                        }
                    }
                }
            })
            .map_err(io::Error::other)?;

        self.jobs
            .for_each_snapshot_in(&read, |_, snapshot| {
                for job in snapshot.as_slice() {
                    references.match_spec(&job.execution);
                }
            })
            .map_err(io::Error::other)?;

        self.agents
            .for_each_snapshot_in(&read, |_, snapshot| {
                for agent in snapshot.as_slice() {
                    match agent {
                        AgentRecordValue::Session(session) => {
                            references.match_spec(&session.execution)
                        }
                        AgentRecordValue::Run(run) => references.match_spec(&run.execution),
                    }
                }
            })
            .map_err(io::Error::other)?;

        Ok(references.in_use)
    }
}

struct ReferenceCheck<'a> {
    remaining: BTreeMap<&'a str, BTreeSet<Digest>>,
    in_use: BTreeSet<RetiredImage>,
}

impl<'a> ReferenceCheck<'a> {
    /// Indexes the batch by repository so each saved reference needs at most one lookup.
    fn new(images: &'a BTreeSet<RetiredImage>) -> Self {
        let mut remaining = BTreeMap::<_, BTreeSet<_>>::new();
        for image in images {
            remaining
                .entry(image.repository.as_str())
                .or_default()
                .insert(image.digest);
        }

        Self {
            remaining,
            in_use: BTreeSet::new(),
        }
    }

    /// Reads the image choices shared by service, job, and agent execution templates.
    fn match_spec<N>(&mut self, spec: &ExecutionSpec<N>) {
        self.match_execution(&spec.image, spec.resolved_execution.as_ref());
    }

    /// Protects the accepted index and each platform that can boot or restart from it.
    fn match_execution(&mut self, source: &str, resolved: Option<&ResolvedExecution>) {
        let Some(resolved) = resolved else {
            self.match_reference(source, None, std::iter::empty());
            return;
        };

        let application_platforms = resolved
            .image_platforms
            .iter()
            .map(|platform| platform.manifest_digest.as_str());
        self.match_reference(
            &resolved.source_reference,
            Some(&resolved.image_digest),
            application_platforms,
        );

        if let Some(guest) = &resolved.boot_bundle_reference {
            let guest_platforms = resolved
                .image_platforms
                .iter()
                .filter_map(|platform| platform.boot_manifest_digest.as_deref());
            self.match_reference(guest, None, guest_platforms);
        }
    }

    /// Matches the repository independently of the registry address, which can differ by node.
    fn match_reference<'r>(
        &mut self,
        source: &str,
        root: Option<&str>,
        platforms: impl Iterator<Item = &'r str>,
    ) {
        if self.remaining.is_empty() {
            return;
        }
        let root = root.and_then(|digest| digest.parse::<Digest>().ok());
        if let Ok(Some(reference)) = crate::images::reference::ManagedReference::parse(source) {
            self.check_repository_references(
                reference.repository,
                root.or_else(|| reference.digest().ok()),
                platforms,
            );
            return;
        }
        let Ok(reference) = source.parse::<Reference>() else {
            return;
        };
        let root = root.or_else(|| reference.digest().and_then(|digest| digest.parse().ok()));
        self.check_repository_references(reference.repository(), root, platforms);
    }

    /// Checks saved digests against the retirement batch. If a workload still
    /// has an unresolved tag, protect every candidate in its repository.
    fn check_repository_references<'r>(
        &mut self,
        repository: &str,
        root: Option<Digest>,
        platforms: impl Iterator<Item = &'r str>,
    ) {
        let Some(candidates) = self.remaining.get_mut(repository) else {
            return;
        };

        if let Some(root) = root {
            let platforms = platforms.filter_map(|digest| digest.parse().ok());
            for digest in std::iter::once(root).chain(platforms) {
                if candidates.remove(&digest) {
                    self.in_use.insert(RetiredImage {
                        repository: repository.to_owned(),
                        digest,
                    });
                }
            }
        } else {
            // A saved reference with only a tag cannot exclude any digest in its repository.
            self.in_use.extend(
                std::mem::take(candidates)
                    .into_iter()
                    .map(|digest| RetiredImage {
                        repository: repository.to_owned(),
                        digest,
                    }),
            );
        }
        if candidates.is_empty() {
            self.remaining.remove(repository);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::types::JobSpecValue;
    use crate::store::replicated::agents::open_agent_store;
    use crate::store::replicated::jobs::open_job_store;
    use crate::store::replicated::services::open_service_store;
    use crate::store::replicated::workloads::open_workload_store;
    use crate::workload::execution::ImagePlatformManifest;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};
    use crate::workload::types::ResolvedExecutionSpec;
    use mantissa_store::uuid_key::UuidKey;
    use uuid::Uuid;

    /// Supplies named content so the assertions identify which image or guest each digest represents.
    fn image(repository: &str, content: &str) -> RetiredImage {
        RetiredImage {
            repository: repository.to_owned(),
            digest: Digest::of(content.as_bytes()),
        }
    }

    /// Keeps both platform manifests and the default guest even when there are no running tasks.
    #[tokio::test]
    async fn retirement_finds_job_retries_and_the_configured_guest() {
        let directory = tempfile::tempdir().expect("temporary state directory");
        let database = Arc::new(
            Database::create(directory.path().join("state.redb")).expect("state database"),
        );
        let actor = Uuid::new_v4();
        let application = image("apps/job", "application index");
        let application_platform = image("apps/job", "application arm64 manifest");
        let saved_guest = image("guests/linux", "guest used by the saved job");
        let guest_platform = image("guests/linux", "guest arm64 manifest");
        let configured_guest = image("guests/linux", "guest selected for new jobs");
        let unused = image("apps/job", "older application index");

        let stores = RetirementReferences {
            database: database.clone(),
            workloads: open_workload_store(database.clone(), actor).expect("workload store"),
            services: open_service_store(database.clone(), actor).expect("service store"),
            jobs: open_job_store(database.clone(), actor).expect("job store"),
            agents: open_agent_store(database, actor).expect("agent store"),
            approved_guest: Some(format!(
                "node-a.example/guests/linux@{}",
                configured_guest.digest
            )),
        };
        let mut execution: ResolvedExecutionSpec = serde_json::from_value(serde_json::json!({
            "image": "node-b.example/apps/job:v1",
            "cpu_millis": 100,
            "memory_bytes": 134_217_728,
        }))
        .expect("job execution template");
        execution.resolved_execution = Some(ResolvedExecution {
            source_reference: format!("node-b.example/apps/job@{}", application.digest),
            image_digest: application.digest.to_string(),
            boot_bundle_reference: Some(format!(
                "node-b.example/guests/linux@{}",
                saved_guest.digest
            )),
            preparation_format: 1,
            sandbox_policy: None,
            image_platforms: vec![ImagePlatformManifest {
                architecture: "aarch64".to_owned(),
                manifest_digest: application_platform.digest.to_string(),
                boot_manifest_digest: Some(guest_platform.digest.to_string()),
            }],
        });
        let job = JobSpecValue::new(
            Uuid::new_v4(),
            "retryable job",
            execution,
            ExecutionPlatform::MicroVm,
            IsolationMode::Standard,
            None,
            Default::default(),
        );
        let job_key = UuidKey::from(job.id);
        stores
            .jobs
            .upsert(&job_key, job)
            .await
            .expect("save the job before its first attempt");

        let expected = BTreeSet::from([
            application,
            application_platform,
            saved_guest,
            guest_platform,
            configured_guest.clone(),
        ]);
        let mut candidates = expected.clone();
        candidates.insert(unused);
        let in_use = stores
            .in_use(&candidates)
            .expect("check the saved references");

        assert_eq!(
            in_use, expected,
            "the job and configured guest keep their own digests available"
        );

        stores
            .jobs
            .remove(&job_key)
            .await
            .expect("remove the saved job");
        let in_use = stores
            .in_use(&candidates)
            .expect("check after removing the job");

        assert_eq!(
            in_use,
            BTreeSet::from([configured_guest]),
            "only the configured guest remains after removing the last workload reference"
        );
    }
}
