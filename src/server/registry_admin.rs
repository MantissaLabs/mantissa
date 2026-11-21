use std::rc::Rc;

use capnp::Error;
use mantissa_protocol::registry_capnp::{RegistryAction, registry_admin, registry_grant_spec};
use mantissa_registry::{Action, ContentStore, GrantSpec};
use uuid::Uuid;

use crate::cluster::ClusterViewState;

/// Manages external registry permissions for the active view on the local admin socket.
pub(super) struct RegistryAdmin {
    store: ContentStore,
    view: ClusterViewState,
}

impl RegistryAdmin {
    /// Shares the grant store with the TLS listener so revocations take effect immediately.
    pub(super) fn new(store: ContentStore, view: ClusterViewState) -> Self {
        Self { store, view }
    }

    /// Runs a grant operation away from the local RPC executor.
    async fn storage<T: Send + 'static>(
        &self,
        operation: impl FnOnce(ContentStore, String) -> mantissa_registry::Result<T> + Send + 'static,
    ) -> Result<T, Error> {
        let store = self.store.clone();
        let view = self.view.active_view().to_string();

        tokio::task::spawn_blocking(move || operation(store, view))
            .await
            .map_err(rpc_error)?
            .map_err(rpc_error)
    }
}

impl registry_admin::Server for RegistryAdmin {
    /// Returns a new login secret only after the verifier is saved to the local registry.
    async fn create(
        self: Rc<Self>,
        params: registry_admin::CreateParams,
        mut results: registry_admin::CreateResults,
    ) -> Result<(), Error> {
        let input = params.get()?.get_spec()?;
        let repositories = input.get_repositories()?;
        let actions = input.get_actions()?;
        if repositories.len() > 32 || actions.len() > 3 {
            return Err(Error::failed(
                "too many repositories or actions in registry grant".into(),
            ));
        }

        let spec = GrantSpec {
            repositories: repositories
                .iter()
                .map(|item| Ok(item?.to_str()?.to_owned()))
                .collect::<Result<_, Error>>()?,
            actions: actions
                .iter()
                .map(|item| item.map(read_action))
                .collect::<Result<_, _>>()?,
            expires_at: input.get_expires_at(),
        };
        let (id, secret) = self
            .storage(move |store, view| store.create_grant(&view, spec))
            .await?;

        let mut output = results.get();
        output.set_id(id.as_bytes());
        output.set_secret(secret.as_str());

        Ok(())
    }

    /// Lists only grant details that an operator needs to identify or revoke credentials.
    async fn list(
        self: Rc<Self>,
        _params: registry_admin::ListParams,
        mut results: registry_admin::ListResults,
    ) -> Result<(), Error> {
        let grants = self.storage(|store, view| store.list_grants(&view)).await?;
        let count = u32::try_from(grants.len()).map_err(rpc_error)?;
        let mut output = results.get().init_grants(count);
        for (index, grant) in (0..count).zip(grants) {
            let mut item = output.reborrow().get(index);
            item.set_id(grant.id.as_bytes());
            item.set_revoked(grant.revoked);
            write_spec(item.init_spec(), grant.spec);
        }

        Ok(())
    }

    /// Invalidates every access token tied to the grant, including tokens already in use by clients.
    async fn revoke(
        self: Rc<Self>,
        params: registry_admin::RevokeParams,
        mut results: registry_admin::RevokeResults,
    ) -> Result<(), Error> {
        let id = Uuid::from_slice(params.get()?.get_id()?).map_err(rpc_error)?;
        let found = self
            .storage(move |store, view| store.revoke_grant(&view, id))
            .await?;

        results.get().set_found(found);

        Ok(())
    }
}

/// Exports the saved scopes without exposing the grant's login verifier.
fn write_spec(mut output: registry_grant_spec::Builder<'_>, spec: GrantSpec) {
    output.set_expires_at(spec.expires_at);
    let mut repositories = output
        .reborrow()
        .init_repositories(spec.repositories.len() as u32);
    for (index, name) in (0..).zip(spec.repositories) {
        repositories.set(index, name.as_str());
    }

    let mut actions = output.init_actions(spec.actions.len() as u32);
    for (index, action) in (0..).zip(spec.actions) {
        let action = match action {
            Action::Pull => RegistryAction::Pull,
            Action::Push => RegistryAction::Push,
            Action::Delete => RegistryAction::Delete,
        };
        actions.set(index, action);
    }
}

/// Maps the admin API actions to the permissions applied by the OCI handlers.
fn read_action(action: RegistryAction) -> Action {
    match action {
        RegistryAction::Pull => Action::Pull,
        RegistryAction::Push => Action::Push,
        RegistryAction::Delete => Action::Delete,
    }
}

/// Reports grant validation and storage failures without including credential material.
fn rpc_error(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}
