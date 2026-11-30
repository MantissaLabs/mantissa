use super::public_sockets::socket_key;
use crate::network::nodeport::nodeport_socket_key::NodePortSocketKey;
use crate::network::nodeport::nodeport_source_keys::{
    SOURCE_POLICY_PREFIX_CAPACITY, ipv4_source_bytes,
};
use crate::network::nodeport::{
    AppliedSourcePolicy, NodePortManifest, NodePortPublication, NodePortSelector,
};
use crate::services::ServiceRegistry;
use crate::services::types::ServiceStatus;
use anyhow::{Context, Result, anyhow, ensure};
use aya::Ebpf;
use aya::maps::{HashOfMaps, LpmTrie, MapData, MapError, lpm_trie};
use mantissa_net::source_cidrs::parse_source_cidrs;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub(super) const SOURCE_POLICY_MAP_NAME: &str = "NODEPORT_SOURCE_RULES";
pub(in crate::network::nodeport) type SourcePrefixMap = LpmTrie<MapData, [u8; 16], u8>;

/// Cache the request and the family-specific ranges written to the socket's trie.
struct InstalledSourceRule {
    requested: Arc<[String]>,
    applied: Arc<[String]>,
}

/// Owns updates to the source rules that ingress and the reply hook share.
pub(super) struct SourcePolicies {
    rules: HashOfMaps<MapData, NodePortSocketKey, SourcePrefixMap>,
    installed: HashMap<NodePortSocketKey, InstalledSourceRule>,
}

impl SourcePolicies {
    /// Take the shared map from ingress after startup has discarded the previous rules.
    pub(super) fn open(ingress: &mut Ebpf) -> Result<Self> {
        let map = ingress
            .take_map(SOURCE_POLICY_MAP_NAME)
            .ok_or_else(|| anyhow!("missing NodePort source policy map"))?;
        Ok(Self {
            rules: map.try_into().context("open NodePort source policy map")?,
            installed: HashMap::new(),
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
        let (source_cidrs, external_access_error) = if let Some(error) = forwarding_error {
            let prefixes = parse_source_cidrs(&manifest.source_cidrs)?;
            let needs_forwarding = prefixes
                .iter()
                .any(|prefix| prefix.addr().is_ipv4() == address.is_ipv4());

            check_selected_manifest(services, manifest)?;
            self.remove(selector, address)?;

            (Arc::from([]), needs_forwarding.then(|| error.to_owned()))
        } else {
            let applied = self.install_ranges(selector, address, manifest, services)?;
            (applied, None)
        };

        Ok(NodePortPublication {
            node_ip: address,
            generation: manifest.generation,
            source_policy: AppliedSourcePolicy {
                manifest_id: manifest.id,
                source_cidrs,
            },
            external_access_error,
        })
    }

    /// Prepare the replacement rule before checking the selected deployment. The final check
    /// keeps a queued refresh from installing old ranges after a redeploy or rollback.
    fn install_ranges(
        &mut self,
        selector: NodePortSelector,
        address: IpAddr,
        manifest: &NodePortManifest,
        services: &ServiceRegistry,
    ) -> Result<Arc<[String]>> {
        let key = socket_key(selector, address);
        let current_rule = self
            .installed
            .get(&key)
            .filter(|rule| rule.requested == manifest.source_cidrs);
        let replacement = if current_rule.is_none() && !manifest.source_cidrs.is_empty() {
            Some(build_source_rule(address, &manifest.source_cidrs)?)
        } else {
            None
        };

        check_selected_manifest(services, manifest)?;

        if let Some(rule) = current_rule {
            return Ok(Arc::clone(&rule.applied));
        }

        let Some((trie, applied)) = replacement else {
            self.remove(selector, address)?;
            return Ok(Arc::clone(&manifest.source_cidrs));
        };

        self.rules
            .insert(key, &trie, 0)
            .context("replace NodePort source rule")?;
        self.installed.insert(
            key,
            InstalledSourceRule {
                requested: Arc::clone(&manifest.source_cidrs),
                applied: Arc::clone(&applied),
            },
        );
        Ok(applied)
    }

    /// Revoke external access for a withdrawn socket or a rule that could not be installed.
    pub(super) fn remove(&mut self, selector: NodePortSelector, address: IpAddr) -> Result<()> {
        let key = socket_key(selector, address);
        if !self.installed.contains_key(&key) {
            return Ok(());
        }

        match self.rules.remove(&key) {
            Ok(()) | Err(MapError::KeyNotFound) => {
                self.installed.remove(&key);
                Ok(())
            }
            Err(error) => Err(error).context("remove NodePort source rule"),
        }
    }
}

/// Check the deployment immediately before attachment or a source rule update so queued
/// discovery work cannot reopen a stopped service or restore a replaced policy. Match the
/// manifest ID as well as the epoch because different manifests can share an epoch.
pub(super) fn check_selected_manifest(
    services: &ServiceRegistry,
    manifest: &NodePortManifest,
) -> Result<()> {
    let current = services
        .get(manifest.service_id)?
        .context("NodePort service is no longer in the registry")?;
    ensure!(
        !matches!(
            current.status(),
            ServiceStatus::Stopping | ServiceStatus::Stopped
        ),
        "NodePort service is stopping or stopped",
    );
    ensure!(
        current.manifest_id == manifest.id && current.service_epoch == manifest.generation,
        "NodePort discovery no longer matches the selected deployment",
    );
    Ok(())
}

/// Fill a detached trie and record exactly the prefixes it will enforce.
pub(in crate::network::nodeport) fn build_source_rule(
    address: IpAddr,
    ranges: &[impl AsRef<str>],
) -> Result<(SourcePrefixMap, Arc<[String]>)> {
    const BPF_F_NO_PREALLOC: u32 = 1;
    let prefixes = parse_source_cidrs(ranges)?;
    let mut rule = SourcePrefixMap::create(SOURCE_POLICY_PREFIX_CAPACITY as u32, BPF_F_NO_PREALLOC)
        .context("create NodePort source prefix map")?;
    let mut applied = Vec::new();

    for prefix in prefixes {
        if prefix.addr().is_ipv4() != address.is_ipv4() {
            continue;
        }

        let key = lpm_trie::Key::new(
            u32::from(prefix.prefix_len()),
            source_address(prefix.network()),
        );
        rule.insert(&key, 1, 0)
            .context("write NodePort source prefix")?;
        applied.push(prefix.to_string());
    }

    Ok((rule, Arc::from(applied)))
}

/// Use the same prefix bytes as the packet hooks for both address families.
pub(in crate::network::nodeport) fn source_address(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => ipv4_source_bytes(address.octets()),
        IpAddr::V6(address) => address.octets(),
    }
}
