use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use http::{Method, StatusCode};
use mantissa_registry::{Action, Error, GrantReader, GrantRecord, GrantSpec, Operation};
use parking_lot::Mutex;
use uuid::Uuid;

use super::RegistryCluster;
use super::transport::ReadAccess;
use crate::cluster::ClusterViewId;
use crate::runtime::registry_auth::RegistryAuth;

const MAX_DOCKER_GRANTS: usize = 2048;
const DOCKER_GRANT_SECONDS: u64 = 15 * 60;

/// Holds the worker's OCI listener address and temporary Docker logins.
#[derive(Default)]
pub(super) struct DockerPullAccess {
    authority: OnceLock<String>,
    grants: Mutex<BTreeMap<Uuid, DockerPullGrant>>,
}

struct DockerPullGrant {
    view: String,
    record: GrantRecord,
}

impl RegistryCluster {
    /// Saves the worker's registry address for Docker, including its advertised address if set.
    pub(crate) fn set_docker_registry_address(&self, origin: &str) -> Result<()> {
        let uri: http::Uri = origin.parse()?;
        let authority = uri
            .authority()
            .context("registry listener has no authority")?;
        self.state
            .docker_pulls
            .authority
            .set(authority.to_string())
            .map_err(|_| anyhow::anyhow!("Docker registry endpoint was already set"))?;

        Ok(())
    }

    /// Gets the registry address that Docker must contact to pull from this worker.
    pub(crate) fn docker_registry_address(&self) -> Result<&str> {
        self.state
            .docker_pulls
            .authority
            .get()
            .map(String::as_str)
            .context("managed Docker pulls require this node's OCI registry listener")
    }

    /// Issues a temporary login that lets Docker pull from one repository.
    /// The login is held only on this worker and belongs to its current view.
    pub(crate) fn issue_docker_pull_credentials(&self, repository: &str) -> Result<RegistryAuth> {
        let registry = self.docker_registry_address()?.to_owned();
        let view = self.state.view.active_view();
        self.require_registry_ready(view)?;
        let view = view.to_string();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut grants = self.state.docker_pulls.grants.lock();
        grants.retain(|_, grant| grant.view == view && grant.record.spec.expires_at > now);
        ensure!(
            grants.len() < MAX_DOCKER_GRANTS,
            "too many managed Docker pull credentials on this node"
        );
        let (id, record, secret) = GrantRecord::issue(GrantSpec {
            repositories: [repository.to_owned()].into(),
            actions: [Action::Pull].into(),
            expires_at: now + DOCKER_GRANT_SECONDS,
        })?;
        grants.insert(id, DockerPullGrant { view, record });

        Ok(RegistryAuth {
            registry,
            username: Some("mantissa".to_owned()),
            password: Some(secret.to_string()),
            identity_token: None,
            registry_token: None,
        })
    }

    /// Looks up a temporary Docker login in its original cluster view.
    /// The HTTPS listener uses this record to verify the login and its permissions.
    pub(super) fn docker_pull_grant(&self, view: &str, id: Uuid) -> Option<GrantRecord> {
        let grants = self.state.docker_pulls.grants.lock();
        let grant = grants.get(&id)?;

        (grant.view == view).then(|| grant.record.clone())
    }

    /// Serves an OCI read from the local image service by forwarding it to
    /// an image holder. The request must stay within the selected repository.
    pub(crate) async fn read_for_local_image_service(
        &self,
        repository: &str,
        request: Request,
    ) -> mantissa_registry::Result<Response> {
        let view = self.state.view.active_view();
        if self.state.catalog.recovery_pending() {
            return Err(Error::Unavailable);
        }
        if request.method() == Method::GET && matches!(request.uri().path(), "/v2" | "/v2/") {
            return Ok(StatusCode::OK.into_response());
        }
        let (actual, operation) = Operation::parse(&request)?;
        if actual != repository {
            return Err(Error::Denied);
        }
        self.authorize_read(
            view,
            repository,
            &operation,
            request.method(),
            ReadAccess::Managed,
        )?;

        #[cfg(all(test, feature = "firecracker-tests"))]
        if let Operation::Blob(digest) = operation
            && request.method() == Method::GET
        {
            *self.state.worker_reads.lock().entry(digest).or_default() += 1;
        }

        let response = self
            .read(view, repository, ReadAccess::Managed, request)
            .await?;

        Ok(response.map(|body| self.fence_body(view, body)))
    }

    /// Checks a registry client's grant on each read. Requests from other
    /// Mantissa members can only read manifests, blobs, and attachments.
    pub(super) fn authorize_read(
        &self,
        view: ClusterViewId,
        repository: &str,
        operation: &Operation,
        method: &Method,
        access: ReadAccess,
    ) -> mantissa_registry::Result<()> {
        if let ReadAccess::Grant(grant) = access {
            return self.verify_grant(view, repository, operation, method, grant);
        }
        if !matches!(*method, Method::GET | Method::HEAD) {
            return Err(Error::Denied);
        }
        if !matches!(
            operation,
            Operation::Manifest(_) | Operation::Blob(_) | Operation::Referrers(_)
        ) {
            return Err(Error::Denied);
        }

        Ok(())
    }
}

impl GrantReader for RegistryCluster {
    /// Lets the OCI listener look up temporary Docker logins on this worker
    /// and registry client grants saved in the cluster catalog.
    fn grant(&self, view: &str, id: Uuid) -> mantissa_registry::Result<Option<GrantRecord>> {
        if let Some(grant) = self.docker_pull_grant(view, id) {
            return Ok(Some(grant));
        }

        self.state.catalog.grant(view, id)
    }
}
