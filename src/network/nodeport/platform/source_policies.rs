use super::public_sockets::socket_key;
use crate::network::nodeport::socket_key::NodePortSocketKey;
use crate::network::nodeport::source_keys::{
    SOURCE_PREFIXES_MAP, SOURCE_RULE_BITS, SOURCE_RULES_MAP, SourcePrefix, ipv4_source_bytes,
    source_prefix,
};
use crate::network::nodeport::{
    AppliedSourcePolicy, NodePortManifest, NodePortPublication, NodePortSelector,
};
use crate::services::ServiceRegistry;
use crate::services::types::ServiceStatus;
use anyhow::{Context, Result, ensure};
use aya::Ebpf;
use aya::maps::{HashMap as BpfHashMap, LpmTrie, MapData, MapError, lpm_trie};
use mantissa_net::source_cidrs::parse_source_cidrs;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::{debug, warn};

type SourcePrefixKey = lpm_trie::Key<SourcePrefix>;

/// Remember which deployment authorized the installed rule, which ranges the socket
/// admits, and which trie entries to free when the grant is withdrawn.
pub(in crate::network::nodeport) struct SourceRule {
    generation: u32,
    manifest: NodePortManifest,
    applied: Arc<[String]>,
    prefixes: Vec<SourcePrefixKey>,
}

/// Own the shared trie and the map that selects one rule per public socket.
pub(in crate::network::nodeport) struct SourcePolicies {
    rules: BpfHashMap<MapData, NodePortSocketKey, u32>,
    prefixes: LpmTrie<MapData, SourcePrefix, u8>,
    installed: HashMap<NodePortSocketKey, SourceRule>,
    last_generation: u32,
}

impl SourcePolicies {
    /// Open the shared policy maps after startup has discarded the old rules.
    pub(in crate::network::nodeport) fn open(ingress: &mut Ebpf) -> Result<Self> {
        let rules = ingress
            .take_map(SOURCE_RULES_MAP)
            .context("find the NodePort source rule index")?;
        let prefixes = ingress
            .take_map(SOURCE_PREFIXES_MAP)
            .context("find the NodePort source prefixes")?;

        Ok(Self {
            rules: rules
                .try_into()
                .context("open the NodePort source rule index")?,
            prefixes: prefixes
                .try_into()
                .context("open the NodePort source prefixes")?,
            installed: HashMap::new(),
            last_generation: 0,
        })
    }

    /// Install the source rule and report what the socket can serve. When forwarding is
    /// unavailable, remove any old grant so requests cannot reach the backend without a reply.
    pub(super) fn install(
        &mut self,
        selector: NodePortSelector,
        address: IpAddr,
        manifest: &NodePortManifest,
        services: &ServiceRegistry,
        forwarding_error: Option<&str>,
    ) -> Result<NodePortPublication> {
        let key = socket_key(selector, address);
        let (source_cidrs, external_access_error) = if let Some(error) = forwarding_error {
            let prefixes = parse_source_cidrs(&manifest.source_cidrs)?;
            let needs_forwarding = prefixes
                .iter()
                .any(|prefix| prefix.addr().is_ipv4() == address.is_ipv4());

            check_selected_manifest(services, manifest)?;
            self.clear(key)?;

            (Arc::from([]), needs_forwarding.then(|| error.to_owned()))
        } else {
            let applied = self.install_ranges(key, manifest, services)?;
            (applied, None)
        };

        Ok(NodePortPublication::Installed {
            node_ip: address,
            generation: manifest.generation,
            source_policy: AppliedSourcePolicy {
                manifest_id: manifest.id,
                source_cidrs,
            },
            external_access_error,
        })
    }

    /// Stage changed ranges before checking the selected deployment. A queued
    /// refresh can only publish a rule if its manifest still owns the service.
    fn install_ranges(
        &mut self,
        key: NodePortSocketKey,
        manifest: &NodePortManifest,
        services: &ServiceRegistry,
    ) -> Result<Arc<[String]>> {
        if let Some(rule) = self.installed.get_mut(&key)
            && rule.manifest.source_cidrs == manifest.source_cidrs
        {
            check_selected_manifest(services, manifest)?;
            rule.manifest = manifest.clone();
            return Ok(Arc::clone(&rule.applied));
        }

        let staged = self.stage(key, manifest)?;
        if let Err(error) = check_selected_manifest(services, manifest) {
            if let Some(rule) = staged {
                self.discard(rule.prefixes);
            }

            return Err(error);
        }

        let Some(rule) = staged else {
            self.clear(key)?;
            return Ok(Arc::from([]));
        };

        self.publish(key, rule)
    }

    /// Write every prefix under a new generation. The shared trie charges
    /// these entries alongside live rules, but no socket selects them yet.
    pub(in crate::network::nodeport) fn stage(
        &mut self,
        key: NodePortSocketKey,
        manifest: &NodePortManifest,
    ) -> Result<Option<SourceRule>> {
        let mut prefixes = parse_source_cidrs(&manifest.source_cidrs)?;
        prefixes.retain(|prefix| prefix.addr().is_ipv4() == (key.family() == 4));
        if prefixes.is_empty() {
            return Ok(None);
        }

        // Packets may still carry a previous generation they read from the
        // socket map. Never reuse that number while these maps are attached.
        let generation = self
            .last_generation
            .checked_add(1)
            .context("NodePort source rule generation space is exhausted")?;
        self.last_generation = generation;

        let mut inserted = Vec::with_capacity(prefixes.len());
        let mut applied = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            let address = source_address(prefix.network());
            let bytes = source_prefix(generation, key.family(), &address);
            let key =
                SourcePrefixKey::new(SOURCE_RULE_BITS + u32::from(prefix.prefix_len()), bytes);
            if let Err(error) = self.prefixes.insert(&key, 1, 0) {
                self.discard(inserted);
                if matches!(&error, MapError::SyscallError(call) if call.io_error.raw_os_error() == Some(libc::ENOSPC))
                {
                    return Err(error).context("NodePort source policy budget is full");
                }

                return Err(error).context("stage NodePort source prefix");
            }

            inserted.push(key);
            applied.push(prefix.to_string());
        }

        Ok(Some(SourceRule {
            generation,
            manifest: manifest.clone(),
            applied: Arc::from(applied),
            prefixes: inserted,
        }))
    }

    /// Switch the socket to the completed rule before removing its old prefixes.
    /// A packet that already read the old generation may be denied during removal.
    pub(in crate::network::nodeport) fn publish(
        &mut self,
        key: NodePortSocketKey,
        rule: SourceRule,
    ) -> Result<Arc<[String]>> {
        if let Err(error) = self.rules.insert(key, rule.generation, 0) {
            self.discard(rule.prefixes);
            return Err(error).context("replace NodePort source rule");
        }

        let applied = Arc::clone(&rule.applied);
        if let Some(old) = self.installed.insert(key, rule) {
            self.discard(old.prefixes);
        }

        Ok(applied)
    }

    /// Identifies the deployment that authorized the rule currently selected by the packet hooks.
    pub(super) fn installed_manifest(
        &self,
        selector: NodePortSelector,
        address: IpAddr,
    ) -> Option<&NodePortManifest> {
        self.installed
            .get(&socket_key(selector, address))
            .map(|rule| &rule.manifest)
    }

    /// Revoke external access before freeing the prefixes for a withdrawn socket.
    pub(super) fn remove(&mut self, selector: NodePortSelector, address: IpAddr) -> Result<()> {
        self.clear(socket_key(selector, address))
    }

    /// Remove the selected generation first so any leftover prefixes are unreachable.
    pub(in crate::network::nodeport) fn clear(&mut self, key: NodePortSocketKey) -> Result<()> {
        if !self.installed.contains_key(&key) {
            return Ok(());
        }

        match self.rules.remove(&key) {
            Ok(()) | Err(MapError::KeyNotFound) => {}
            Err(MapError::SyscallError(error))
                if error.io_error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("remove NodePort source rule"),
        }

        if let Some(rule) = self.installed.remove(&key) {
            self.discard(rule.prefixes);
        }

        Ok(())
    }

    /// Return space for a rule that was never published or has already been
    /// unlinked. A failed deletion leaves the entry charged to the trie.
    fn discard(&mut self, keys: Vec<SourcePrefixKey>) {
        let mut failure = None;
        for key in keys {
            if let Err(error) = self.prefixes.remove(&key) {
                failure.get_or_insert(error);
            }
        }

        if let Some(error) = failure {
            warn!(target: "network", "could not remove unused NodePort source prefixes: {error:#}");
        }
    }
}

/// A stop cancels queued publications even when the service still owns the same manifest.
#[derive(Debug, thiserror::Error)]
#[error("NodePort service is stopping or stopped")]
pub(super) struct ServiceStopped;

/// Prevent a queued discovery refresh from reopening a stopped service or
/// restoring an old source rule after a deployment changed.
pub(super) fn check_selected_manifest(
    services: &ServiceRegistry,
    manifest: &NodePortManifest,
) -> Result<()> {
    let current = services
        .get(manifest.service_id)?
        .context("NodePort service is no longer in the registry")?;

    if matches!(
        current.status(),
        ServiceStatus::Stopping | ServiceStatus::Stopped
    ) {
        debug!(
            target: "network",
            service_id = %manifest.service_id,
            "skipping NodePort publication because the service is shutting down"
        );
        return Err(ServiceStopped.into());
    }

    // Different manifests can share an epoch, so check both identifiers.
    ensure!(
        current.manifest_id == manifest.id && current.service_epoch == manifest.generation,
        "NodePort discovery no longer matches the selected deployment",
    );
    Ok(())
}

/// Use the same prefix bytes as the packet hooks for both address families.
pub(in crate::network::nodeport) fn source_address(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => ipv4_source_bytes(address.octets()),
        IpAddr::V6(address) => address.octets(),
    }
}
