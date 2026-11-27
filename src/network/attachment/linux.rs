use anyhow::{Context, Result, anyhow};
use futures::{StreamExt, TryStreamExt};
use libc;
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage, route::RouteType};
use rtnetlink::{Handle, LinkUnspec, LinkVeth};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::task::spawn_blocking;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::config;
use crate::runtime::types::RuntimeAttachmentTarget;

use super::{
    AttachmentProvisionerApi, AttachmentProvisioningRequest, host_iface_name, instance_iface_name,
};
use async_trait::async_trait;
use nix::sched::{CloneFlags, setns};

mod tap;

pub(crate) use tap::{TapFirewallInventory, remove_owned_tap, tap_available, verify_owned_tap};

#[derive(Clone)]
pub struct AttachmentProvisioner {
    handle: Option<Handle>,
}

impl Default for AttachmentProvisioner {
    /// Build a privileged Linux provisioner for tests and callers that need `Default`.
    fn default() -> Self {
        match Self::new() {
            Ok(provisioner) => provisioner,
            Err(err) => {
                warn!(
                    target: "network",
                    "failed to initialize default attachment provisioner: {err}"
                );
                Self::unavailable()
            }
        }
    }
}

impl AttachmentProvisioner {
    /// Returns a kernel-backed attachment provisioner when runtime networking is enabled on this
    /// node, or a stub provisioner otherwise.
    pub fn new() -> Result<Self> {
        if !config::kernel_network_provisioning_enabled() {
            debug!(
                target: "network",
                "kernel network provisioning disabled by config; using stub attachment provisioner"
            );
            return Ok(Self::unavailable());
        }
        if unsafe { libc::geteuid() } != 0 {
            debug!(
                target: "network",
                "running unprivileged; using stub attachment provisioner"
            );
            return Ok(Self::unavailable());
        }

        let (connection, handle, _) =
            rtnetlink::new_connection().context("failed to open rtnetlink connection")?;
        tokio::spawn(connection);
        Ok(Self {
            handle: Some(handle),
        })
    }

    /// Return a stub provisioner used when privileges or kernel networking support are absent.
    pub fn unavailable() -> Self {
        Self { handle: None }
    }

    /// Return the rtnetlink handle when kernel attachment provisioning is enabled.
    fn handle(&self) -> Option<&Handle> {
        self.handle.as_ref()
    }

    /// Returns whether the host-side veth for one runtime attachment still exists and remains
    /// bridged into the overlay dataplane.
    ///
    /// Restart recovery depends on this meaning "traffic can still reach the overlay bridge", not
    /// merely "a link with the deterministic name still exists". Detached leftovers must return
    /// false so the workload manager re-provisions them.
    pub async fn attachment_exists(&self, attachment_id: Uuid) -> Result<bool> {
        let Some(handle) = self.handle() else {
            return Ok(false);
        };
        let host_if = host_iface_name(attachment_id);
        Ok(self
            .link_state(handle, &host_if)
            .await?
            .and_then(|state| state.controller)
            .is_some())
    }

    /// Reconnects an owned TAP to its bridge or rebuilds the veth pair for a
    /// runtime namespace. A live VM retains the descriptor of its original TAP.
    pub async fn ensure_attachment(
        &self,
        request: &AttachmentProvisioningRequest<'_>,
    ) -> Result<()> {
        let Some(handle) = self.handle() else {
            anyhow::ensure!(
                !matches!(
                    request.attachment_target,
                    RuntimeAttachmentTarget::TapDevice(_)
                ),
                "TAP attachments require kernel network provisioning"
            );
            debug!(
                target: "task",
                attachment = %request.network.attachment_id,
                "skipping attachment provisioning; rtnetlink unavailable"
            );
            return Ok(());
        };

        let host_if = host_iface_name(request.network.attachment_id);
        let instance_if = instance_iface_name(request.network.attachment_id);

        let bridge_name = request.bridge_name;
        let bridge_index = self
            .link_index(handle, bridge_name)
            .await?
            .context("bridge missing while configuring attachment")?;

        if let RuntimeAttachmentTarget::TapDevice(target) = request.attachment_target {
            return tap::ensure(handle, bridge_index, request, target).await;
        }

        let netns_pid = namespace_pid_for_attachment_target(request.attachment_target)?;
        let host_index = match self.link_state(handle, &host_if).await? {
            Some(existing) => {
                anyhow::ensure!(
                    !tap::is_tap(&host_if),
                    "existing TAP {host_if} belongs to a microVM launch"
                );
                debug!(
                    target: "task",
                    attachment = %request.network.attachment_id,
                    host_if = host_if,
                    host_index = existing.index,
                    host_controller = existing.controller,
                    bridge = bridge_name,
                    bridge_index,
                    "replacing stale runtime attachment host interface before reprovisioning"
                );
                self.delete_link(handle, existing.index, &host_if).await?;
                self.create_veth(handle, &host_if, &instance_if).await?;
                self.link_index(handle, &host_if)
                    .await?
                    .context("veth host interface missing after recreation")?
            }
            None => {
                self.create_veth(handle, &host_if, &instance_if).await?;
                self.link_index(handle, &host_if)
                    .await?
                    .context("veth host interface missing after creation")?
            }
        };

        let container_index = self
            .link_index(handle, &instance_if)
            .await?
            .context("veth peer interface missing after creation")?;

        if request.network.mtu > 0 {
            handle
                .link()
                .set(
                    LinkUnspec::new_with_index(host_index)
                        .mtu(request.network.mtu)
                        .build(),
                )
                .execute()
                .await
                .with_context(|| {
                    format!("failed to set mtu {} on {host_if}", request.network.mtu)
                })?;
        }

        handle
            .link()
            .set(
                LinkUnspec::new_with_index(host_index)
                    .controller(bridge_index)
                    .build(),
            )
            .execute()
            .await
            .with_context(|| format!("failed to enslave {host_if} to {bridge_name}"))?;

        handle
            .link()
            .set(LinkUnspec::new_with_index(host_index).up().build())
            .execute()
            .await
            .with_context(|| format!("failed to bring {host_if} up"))?;

        let netns_pid_u32: u32 = netns_pid
            .try_into()
            .context("runtime network namespace pid is negative")?;

        handle
            .link()
            .set(
                LinkUnspec::new_with_index(container_index)
                    .setns_by_pid(netns_pid_u32)
                    .build(),
            )
            .execute()
            .await
            .with_context(|| {
                format!("failed to move {instance_if} to runtime network namespace pid {netns_pid}")
            })?;

        self.configure_instance_interface(
            instance_if.clone(),
            request.network.mtu,
            request.network.address,
            request.network.prefix,
            request.network.mac.clone(),
            netns_pid,
        )
        .await
        .with_context(|| format!("configure runtime interface {instance_if}"))?;

        Ok(())
    }

    /// Configure the runtime-side veth from inside the target network namespace.
    async fn configure_instance_interface(
        &self,
        iface: String,
        mtu: u32,
        assigned_addr: IpAddr,
        prefix: u8,
        mac: String,
        network_namespace_pid: i32,
    ) -> Result<()> {
        let mac_bytes = parse_mac(&mac)?;

        spawn_blocking(move || {
            configure_instance_interface_blocking(
                iface,
                mtu,
                assigned_addr,
                prefix,
                mac_bytes,
                network_namespace_pid,
            )
        })
        .await
        .context("configure runtime interface task failed")??;

        Ok(())
    }

    /// Deletes container veths. TAPs retain their launch ownership until the VMM exits.
    pub async fn teardown_attachment(&self, attachment_id: Uuid) -> Result<()> {
        let Some(handle) = self.handle() else {
            return Ok(());
        };
        let host_if = host_iface_name(attachment_id);
        if tap::is_tap(&host_if) {
            return Ok(());
        }

        if let Some(index) = self.link_index(handle, &host_if).await?
            && let Err(err) = handle.link().del(index).execute().await
        {
            match err {
                rtnetlink::Error::NetlinkError(message) => {
                    let raw = message.raw_code();
                    let errno = raw.abs();
                    if errno == libc::ENODEV || errno == libc::ENOENT || errno == libc::ENXIO {
                        debug!(
                            target: "task",
                            link = host_if,
                            errno,
                            raw_code = raw,
                            "interface already removed while deleting; ignoring"
                        );
                    } else {
                        return Err(rtnetlink::Error::NetlinkError(message))
                            .with_context(|| format!("failed to delete interface {host_if}"));
                    }
                }
                other => {
                    return Err(other)
                        .with_context(|| format!("failed to delete interface {host_if}"));
                }
            }
        }
        Ok(())
    }

    /// Ensure one static VXLAN FDB entry points a task MAC at a remote underlay address.
    pub async fn ensure_remote_fdb(
        &self,
        vxlan_name: &str,
        mac: &str,
        dst: std::net::IpAddr,
    ) -> Result<bool> {
        let Some(handle) = self.handle() else {
            return Ok(false);
        };
        let vxlan_index = self
            .link_index(handle, vxlan_name)
            .await?
            .context("vxlan interface missing while programming fdb")?;

        let mac_bytes = parse_mac(mac)?;
        match self
            .program_fdb_entry(handle, vxlan_index, &mac_bytes, dst)
            .await
        {
            Ok(()) => {
                debug!(
                    target: "network",
                    vxlan = vxlan_name,
                    mac,
                    dst = %dst,
                    "programmed static vxlan fdb entry"
                );
                Ok(true)
            }
            Err(rtnetlink::Error::NetlinkError(message))
                if message.raw_code().abs() == libc::EOPNOTSUPP =>
            {
                debug!(
                    target: "network",
                    vxlan = vxlan_name,
                    mac,
                    dst = %dst,
                    "kernel rejected static fdb entry (unsupported); continuing"
                );
                Ok(false)
            }
            Err(err) => {
                Err(err).with_context(|| format!("failed to program fdb entry {mac} -> {dst}"))
            }
        }
    }

    /// Remove one static VXLAN FDB entry when the remote task or peer is withdrawn.
    pub async fn remove_remote_fdb(
        &self,
        vxlan_name: &str,
        mac: &str,
        dst: std::net::IpAddr,
    ) -> Result<()> {
        let Some(handle) = self.handle() else {
            return Ok(());
        };
        let vxlan_index = match self.link_index(handle, vxlan_name).await? {
            Some(idx) => idx,
            None => return Ok(()),
        };

        let mac_bytes = parse_mac(mac)?;

        if let Err(err) = self
            .delete_fdb_entry(handle, vxlan_index, &mac_bytes, dst)
            .await
        {
            // A missing entry is already converged: every other netlink error means the stale
            // forwarding row may still be present and must be surfaced to the reconciler.
            if let rtnetlink::Error::NetlinkError(ref message) = err
                && message
                    .code
                    .map(|code| code.get() == -libc::ENOENT)
                    .unwrap_or(false)
            {
                return Ok(());
            }
            return Err(err).with_context(|| format!("remove fdb entry {mac} -> {dst}"));
        }

        Ok(())
    }

    /// Ensure the all-zero VXLAN flood entry for broadcast and unknown-unicast delivery.
    pub async fn ensure_flood_entry(
        &self,
        vxlan_name: &str,
        dst: std::net::IpAddr,
    ) -> Result<bool> {
        self.ensure_remote_fdb(vxlan_name, "00:00:00:00:00:00", dst)
            .await
    }

    /// Remove one VXLAN flood entry when a peer no longer participates in the overlay.
    pub async fn remove_flood_entry(&self, vxlan_name: &str, dst: std::net::IpAddr) -> Result<()> {
        self.remove_remote_fdb(vxlan_name, "00:00:00:00:00:00", dst)
            .await
    }

    /// Read the VXLAN FDB entries currently programmed in the kernel for this device.
    ///
    /// Returns `(mac, dst)` tuples only for entries that carry an explicit destination, which is
    /// exactly the shape Mantissa manages for remote unicast and flood forwarding.
    pub async fn list_remote_fdb(&self, vxlan_name: &str) -> Result<Vec<(String, IpAddr)>> {
        let Some(handle) = self.handle() else {
            return Ok(Vec::new());
        };
        let vxlan_index = match self.link_index(handle, vxlan_name).await? {
            Some(idx) => idx,
            None => return Ok(Vec::new()),
        };

        // VXLAN forwarding lives in the Linux bridge FDB, not the normal IP neighbour table.
        // Reconciliation compares the kernel's observed `(mac, underlay-ip)` entries against
        // Mantissa's desired replicated network state, then deletes observed entries that belong
        // to left peers. The high-level rtnetlink neighbour dump does not select `AF_BRIDGE`, so
        // build the bridge-family request directly; otherwise stale VXLAN entries are invisible.
        let mut message = NeighbourMessage::default();
        message.header.family = AddressFamily::Bridge;
        message.header.ifindex = vxlan_index;

        let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(message));
        request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

        let mut handle = handle.clone();
        let mut stream = handle
            .request(request)
            .context("start bridge fdb dump request")?;
        let mut entries = Vec::new();

        while let Some(message) = stream.next().await {
            let msg = match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(msg)) => msg,
                NetlinkPayload::Error(err) if err.code.is_some() => {
                    return Err(rtnetlink::Error::NetlinkError(err))
                        .context("list vxlan fdb entries");
                }
                _ => continue,
            };
            if msg.header.ifindex != vxlan_index {
                continue;
            }

            let mut mac: Option<String> = None;
            let mut dst: Option<IpAddr> = None;
            for attr in msg.attributes {
                match attr {
                    NeighbourAttribute::LinkLocalAddress(value) => {
                        mac = format_mac_bytes(&value);
                    }
                    NeighbourAttribute::Destination(NeighbourAddress::Inet(addr)) => {
                        dst = Some(IpAddr::V4(addr));
                    }
                    NeighbourAttribute::Destination(NeighbourAddress::Inet6(addr)) => {
                        dst = Some(IpAddr::V6(addr));
                    }
                    NeighbourAttribute::Destination(NeighbourAddress::Other(value)) => {
                        dst = parse_bridge_fdb_destination(&value);
                    }
                    _ => {}
                }
            }

            if let (Some(mac), Some(dst)) = (mac, dst) {
                entries.push((mac, dst));
            }
        }

        Ok(entries)
    }

    /// Create the deterministic host/runtime veth pair for one workload attachment.
    async fn create_veth(&self, handle: &Handle, host_if: &str, container_if: &str) -> Result<()> {
        handle
            .link()
            .add(LinkVeth::new(host_if, container_if).build())
            .execute()
            .await
            .with_context(|| format!("failed to create veth {host_if}<->{container_if}"))?;
        Ok(())
    }

    /// Deletes one host-side link by index while tolerating races where the kernel has already
    /// removed it between discovery and teardown.
    async fn delete_link(&self, handle: &Handle, index: u32, link_name: &str) -> Result<()> {
        if let Err(err) = handle.link().del(index).execute().await {
            match err {
                rtnetlink::Error::NetlinkError(message) => {
                    let raw = message.raw_code();
                    let errno = raw.abs();
                    if errno == libc::ENODEV || errno == libc::ENOENT || errno == libc::ENXIO {
                        debug!(
                            target: "task",
                            link = link_name,
                            errno,
                            raw_code = raw,
                            "interface already removed while deleting stale attachment; ignoring"
                        );
                    } else {
                        return Err(rtnetlink::Error::NetlinkError(message))
                            .with_context(|| format!("failed to delete interface {link_name}"));
                    }
                }
                other => {
                    return Err(other)
                        .with_context(|| format!("failed to delete interface {link_name}"));
                }
            }
        }
        Ok(())
    }

    /// Returns the host-side link index together with its current controller/master when the
    /// interface still exists in the host namespace.
    async fn link_state(&self, handle: &Handle, name: &str) -> Result<Option<LinkState>> {
        // Capture the first matching link but continue polling until the dump ends.
        // Dropping rtnetlink dump streams early leaves later kernel responses with no
        // request receiver, which netlink-proto reports as a forwarding warning.
        let mut stream = handle.link().get().match_name(name.to_string()).execute();
        let mut state = None;

        loop {
            match stream.try_next().await {
                Ok(Some(msg)) => {
                    if state.is_none() {
                        state = Some(LinkState {
                            index: msg.header.index,
                            controller: link_controller(msg.attributes.iter()),
                        });
                    }
                }
                Ok(None) => return Ok(state),
                Err(rtnetlink::Error::NetlinkError(message)) => {
                    let raw = message.raw_code();
                    let errno = raw.abs();
                    if errno == libc::ENODEV || errno == libc::ENOENT {
                        debug!(
                            target: "task",
                            link = name,
                            errno,
                            raw_code = raw,
                            "link lookup returned ENODEV/ENOENT; treating as absent"
                        );
                        return Ok(None);
                    }
                    return Err(rtnetlink::Error::NetlinkError(message))
                        .context("query link state");
                }
                Err(err) => return Err(err).context("query link state"),
            }
        }
    }

    /// Returns the link index for one host-namespace interface when it still exists.
    async fn link_index(&self, handle: &Handle, name: &str) -> Result<Option<u32>> {
        Ok(self
            .link_state(handle, name)
            .await?
            .map(|state| state.index))
    }

    /// Submit the netlink message required to add or replace one VXLAN bridge FDB entry.
    async fn program_fdb_entry(
        &self,
        handle: &Handle,
        vxlan_index: u32,
        mac: &[u8],
        dst: IpAddr,
    ) -> Result<(), rtnetlink::Error> {
        let is_flood = mac.iter().all(|byte| *byte == 0);
        if is_flood {
            let mut message = NeighbourMessage::default();
            message.header.family = AddressFamily::Bridge;
            message.header.ifindex = vxlan_index;
            message.header.state = NeighbourState::Permanent;
            message.header.flags = NeighbourFlags::Own;
            message.header.kind = RouteType::Unspec;

            message
                .attributes
                .push(NeighbourAttribute::LinkLocalAddress(mac.to_vec()));
            message
                .attributes
                .push(NeighbourAttribute::Destination(match dst {
                    IpAddr::V4(v4) => NeighbourAddress::from(v4),
                    IpAddr::V6(v6) => NeighbourAddress::from(v6),
                }));

            let mut request = NetlinkMessage::from(RouteNetlinkMessage::NewNeighbour(message));
            request.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND;
            return self.submit_request(request).await;
        }

        if let IpAddr::V6(v6) = dst {
            // The rtnetlink neighbour builder is historically brittle for bridge FDB entries that
            // carry IPv6 destinations. Build the netlink message directly so VXLAN forwarding works
            // reliably when the underlay is IPv6 (e.g. VXLAN-over-WireGuard).
            let mut message = NeighbourMessage::default();
            message.header.family = AddressFamily::Bridge;
            message.header.ifindex = vxlan_index;
            message.header.state = NeighbourState::Permanent;
            message.header.flags = NeighbourFlags::Own;
            message.header.kind = RouteType::Unspec;

            message
                .attributes
                .push(NeighbourAttribute::LinkLocalAddress(mac.to_vec()));
            message
                .attributes
                .push(NeighbourAttribute::Destination(NeighbourAddress::from(v6)));

            let mut request = NetlinkMessage::from(RouteNetlinkMessage::NewNeighbour(message));
            request.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
            return self.submit_request(request).await;
        }

        handle
            .neighbours()
            .add_bridge(vxlan_index, mac)
            .flags(NeighbourFlags::Own)
            .destination(dst)
            .replace()
            .execute()
            .await
    }

    /// Submit the netlink message required to delete one VXLAN bridge FDB entry.
    async fn delete_fdb_entry(
        &self,
        _handle: &Handle,
        vxlan_index: u32,
        mac: &[u8],
        dst: IpAddr,
    ) -> Result<(), rtnetlink::Error> {
        let mut message = NeighbourMessage::default();
        message.header.family = AddressFamily::Bridge;
        message.header.ifindex = vxlan_index;
        message.header.state = NeighbourState::Permanent;
        message.header.flags = NeighbourFlags::Own;
        message.header.kind = RouteType::Unspec;

        message
            .attributes
            .push(NeighbourAttribute::LinkLocalAddress(mac.to_vec()));
        message
            .attributes
            .push(NeighbourAttribute::Destination(match dst {
                IpAddr::V4(v4) => NeighbourAddress::from(v4),
                IpAddr::V6(v6) => NeighbourAddress::from(v6),
            }));

        let mut request = NetlinkMessage::from(RouteNetlinkMessage::DelNeighbour(message));
        request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        self.submit_request(request).await
    }

    /// Submit a raw route-netlink request and surface any kernel error acknowledgement.
    async fn submit_request(
        &self,
        request: NetlinkMessage<RouteNetlinkMessage>,
    ) -> Result<(), rtnetlink::Error> {
        let Some(handle) = self.handle() else {
            return Ok(());
        };
        let mut responses = handle.clone().request(request)?;
        while let Some(message) = responses.next().await {
            if let NetlinkPayload::Error(err) = message.payload {
                return Err(rtnetlink::Error::NetlinkError(err));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl AttachmentProvisionerApi for AttachmentProvisioner {
    /// Trait-forwarder for checking attachment existence through the Linux provisioner.
    async fn attachment_exists(&self, attachment_id: Uuid) -> Result<bool> {
        AttachmentProvisioner::attachment_exists(self, attachment_id).await
    }

    /// Trait-forwarder for creating or repairing a Linux runtime attachment.
    async fn ensure_attachment(&self, request: &AttachmentProvisioningRequest<'_>) -> Result<()> {
        AttachmentProvisioner::ensure_attachment(self, request).await
    }

    /// Trait-forwarder for deleting a Linux runtime attachment.
    async fn teardown_attachment(&self, attachment_id: Uuid) -> Result<()> {
        AttachmentProvisioner::teardown_attachment(self, attachment_id).await
    }

    /// Trait-forwarder for programming remote VXLAN FDB entries.
    async fn ensure_remote_fdb(&self, vxlan_name: &str, mac: &str, dst: IpAddr) -> Result<bool> {
        AttachmentProvisioner::ensure_remote_fdb(self, vxlan_name, mac, dst).await
    }

    /// Trait-forwarder for removing remote VXLAN FDB entries.
    async fn remove_remote_fdb(&self, vxlan_name: &str, mac: &str, dst: IpAddr) -> Result<()> {
        AttachmentProvisioner::remove_remote_fdb(self, vxlan_name, mac, dst).await
    }

    /// Trait-forwarder for programming VXLAN flood entries.
    async fn ensure_flood_entry(&self, vxlan_name: &str, dst: IpAddr) -> Result<bool> {
        AttachmentProvisioner::ensure_flood_entry(self, vxlan_name, dst).await
    }

    /// Trait-forwarder for removing VXLAN flood entries.
    async fn remove_flood_entry(&self, vxlan_name: &str, dst: IpAddr) -> Result<()> {
        AttachmentProvisioner::remove_flood_entry(self, vxlan_name, dst).await
    }

    /// Trait-forwarder for listing Linux VXLAN FDB entries.
    async fn list_remote_fdb(&self, vxlan_name: &str) -> Result<Vec<(String, IpAddr)>> {
        AttachmentProvisioner::list_remote_fdb(self, vxlan_name).await
    }
}

/// Parse a colon-delimited MAC string into the byte vector expected by rtnetlink.
fn parse_mac(mac: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(6);
    for part in mac.split(':') {
        if part.len() != 2 {
            return Err(anyhow!("invalid mac address {mac}"));
        }
        bytes.push(u8::from_str_radix(part, 16).context("invalid mac component")?);
    }
    if bytes.len() != 6 {
        return Err(anyhow!("invalid mac address {mac}"));
    }
    Ok(bytes)
}

/// Captures the minimal host-side link metadata needed to decide whether one attachment is still
/// wired into the overlay dataplane.
struct LinkState {
    index: u32,
    controller: Option<u32>,
}

/// Extract the current master/controller index from one rtnetlink link attribute list.
fn link_controller<'a>(attributes: impl IntoIterator<Item = &'a LinkAttribute>) -> Option<u32> {
    attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::Controller(index) => Some(*index),
            _ => None,
        })
}

/// Format a six-byte kernel MAC address as the canonical lower-case string representation.
fn format_mac_bytes(mac: &[u8]) -> Option<String> {
    if mac.len() != 6 {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    ))
}

/// Decode the raw `NDA_DST` payload returned by bridge-family FDB dumps.
///
/// In an `AF_BRIDGE` neighbour dump the netlink crate does not know whether `NDA_DST` contains an
/// IPv4 or IPv6 underlay address, so it exposes the bytes as `NeighbourAddress::Other`. Mantissa
/// needs the destination IP to identify the exact FDB row to delete, for example
/// `02:... -> 192.0.2.10` or `00:00:00:00:00:00 -> 192.0.2.10`. Four bytes mean IPv4, sixteen
/// bytes mean IPv6, and any other payload is not a VXLAN destination Mantissa can reconcile.
fn parse_bridge_fdb_destination(value: &[u8]) -> Option<IpAddr> {
    match value.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            value[0], value[1], value[2], value[3],
        ))),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(value);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Enter the runtime network namespace, configure the interface, and restore the host namespace.
fn configure_instance_interface_blocking(
    iface: String,
    mtu: u32,
    assigned_ip: IpAddr,
    prefix: u8,
    mac_bytes: Vec<u8>,
    network_namespace_pid: i32,
) -> Result<()> {
    let host_ns = File::open("/proc/self/ns/net").context("open host network namespace")?;
    let target_ns = File::open(format!("/proc/{network_namespace_pid}/ns/net"))
        .context("open runtime network namespace")?;

    setns(&target_ns, CloneFlags::empty()).context("enter runtime network namespace")?;

    let configure_result =
        configure_interface_in_current_ns(&iface, mtu, assigned_ip, prefix, mac_bytes);

    let restore_result =
        setns(&host_ns, CloneFlags::empty()).context("restore host network namespace");

    if let Err(err) = configure_result {
        restore_result?;
        return Err(err);
    }

    restore_result?;
    configure_result
}

/// Configure the moved veth inside the currently active network namespace.
fn configure_interface_in_current_ns(
    iface: &str,
    mtu: u32,
    assigned_ip: IpAddr,
    prefix: u8,
    mac_bytes: Vec<u8>,
) -> Result<()> {
    let rt = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .context("create runtime for network namespace operations")?;

    rt.block_on(async move {
        let (connection, handle, _) = rtnetlink::new_connection()
            .context("open rtnetlink connection in runtime namespace")?;
        tokio::spawn(connection);

        // The runtime namespace lookup should also drain the link dump. There is only
        // one expected interface name, but rtnetlink still delivers it through a stream.
        let mut links = handle.link().get().match_name(iface.to_string()).execute();
        let mut index = None;
        while let Some(link) = links
            .try_next()
            .await
            .context("query runtime interface state")?
        {
            if index.is_none() {
                index = Some(link.header.index);
            }
        }
        let index = index.context("runtime interface missing after namespace move")?;

        if mtu > 0 {
            handle
                .link()
                .set(LinkUnspec::new_with_index(index).mtu(mtu).build())
                .execute()
                .await
                .context("set runtime interface mtu")?;
        }

        handle
            .link()
            .set(
                LinkUnspec::new_with_index(index)
                    .address(mac_bytes.clone())
                    .build(),
            )
            .execute()
            .await
            .context("assign runtime interface mac")?;

        handle
            .address()
            .add(index, assigned_ip, prefix)
            .replace()
            .execute()
            .await
            .context("assign overlay ip to runtime interface")?;

        handle
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .context("bring runtime overlay interface up")?;

        Ok(())
    })
}

/// Resolve the supported runtime attachment target into a Linux network namespace PID.
fn namespace_pid_for_attachment_target(target: &RuntimeAttachmentTarget) -> Result<i32> {
    match target {
        RuntimeAttachmentTarget::NetworkNamespacePid(pid) => Ok(*pid),
        RuntimeAttachmentTarget::NetworkNamespacePath(path) => Err(anyhow!(
            "network-namespace path attachment targets are not supported by the linux provisioner yet: {path}"
        )),
        RuntimeAttachmentTarget::TapDevice(_) => Err(anyhow!("TAPs have no runtime namespace PID")),
    }
}

#[cfg(test)]
mod tests {
    use super::link_controller;
    use rtnetlink::packet_route::link::LinkAttribute;

    #[test]
    fn link_controller_returns_none_when_link_has_no_master() {
        let attributes = [LinkAttribute::IfName("mnth-test".to_string())];
        assert_eq!(link_controller(attributes.iter()), None);
    }

    #[test]
    fn link_controller_returns_master_index_when_present() {
        let attributes = [
            LinkAttribute::IfName("mnth-test".to_string()),
            LinkAttribute::Controller(42),
        ];
        assert_eq!(link_controller(attributes.iter()), Some(42));
    }
}
