use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{Xdp, XdpMode};
use futures::TryStreamExt;
use nlink::tuntap::{Mode, TunTap};
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage, LinkXdp};
use rtnetlink::{Handle, LinkUnspec};
use uuid::Uuid;

use crate::network::embedded_bpf::{BpfObject, BpfObjectResolver};
use crate::runtime::types::{RuntimeTapTarget, TapProvisioning};

use super::{AttachmentProvisioningRequest, host_iface_name, parse_mac};

mod firewall;

pub(crate) use firewall::TapFirewallInventory;

const GUARD: &str = "tap_guard";

/// Keeps nodes without kernel provisioning or the guard artifact out of TAP placement.
pub(crate) fn tap_available() -> bool {
    crate::config::kernel_network_provisioning_enabled()
        && std::path::Path::new("/dev/net/tun").exists()
        && BpfObjectResolver::new(crate::config::bpf_artifact_dir())
            .resolve(GUARD)
            .is_ok()
}

/// Keeps TAPs out of the veth replacement and deletion paths.
pub(super) fn is_tap(name: &str) -> bool {
    tap_flags(name).is_ok_and(|flags| flags & libc::IFF_TAP as u32 != 0)
}

/// Reads the Linux TUN/TAP flags so an ordinary bridge port cannot be adopted as a TAP.
fn tap_flags(name: &str) -> Result<u32> {
    let flags = fs::read_to_string(format!("/sys/class/net/{name}/tun_flags"))?;

    Ok(u32::from_str_radix(
        flags.trim().trim_start_matches("0x"),
        16,
    )?)
}

/// Marks the full launch and attachment identity even though Linux link names are short.
fn owner_alias(attachment: Uuid, launch: Uuid) -> String {
    format!("mantissa:{attachment}:{launch}")
}

/// Associates the BPF link with the launch so it survives daemon exit and remains removable.
fn guard_pin(attachment: Uuid, target: &RuntimeTapTarget) -> PathBuf {
    PathBuf::from("/sys/fs/bpf/mantissa_taps").join(format!(
        "{}_{}",
        attachment.simple(),
        target.launch_id.simple()
    ))
}

/// Looks up one link by its kernel name while allowing its deletion to race with the lookup.
async fn link(handle: &Handle, name: &str) -> Result<Option<LinkMessage>> {
    let mut messages = handle.link().get().match_name(name.to_owned()).execute();

    match messages.try_next().await {
        Ok(link) => Ok(link),
        Err(rtnetlink::Error::NetlinkError(error)) if error.raw_code() == -libc::ENODEV => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Checks the launch marker and kernel owner before adopting or removing a TAP.
fn matches_owner(
    link: &LinkMessage,
    name: &str,
    attachment: Uuid,
    target: &RuntimeTapTarget,
) -> Result<bool> {
    let expected_alias = owner_alias(attachment, target.launch_id);
    let owned = link
        .attributes
        .iter()
        .any(|attr| matches!(attr, LinkAttribute::IfAlias(alias) if alias == &expected_alias));

    if !owned {
        return Ok(false);
    }

    ensure!(
        is_tap(name),
        "link {name} has the launch marker but is not a TAP"
    );

    for attribute in ["owner", "group"] {
        let value = fs::read_to_string(format!("/sys/class/net/{name}/{attribute}"))?;
        ensure!(
            value.trim().parse::<u32>().ok() == Some(target.uid),
            "TAP {name} has an unexpected {attribute}"
        );
    }

    Ok(true)
}

/// Checks the recorded guard is still installed before a VM can send to the bridge.
fn guard_attached(link: &LinkMessage, attachment: Uuid, target: &RuntimeTapTarget) -> Result<bool> {
    let path = guard_pin(attachment, target);

    if !path.try_exists()? {
        return Ok(false);
    }

    let pin = PinnedLink::from_pin(path)?;
    let id = FdLink::from(pin).info()?.program_id();

    Ok(link.attributes.iter().any(|attr| {
        matches!(attr, LinkAttribute::Xdp(state) if state.iter().any(|attr| {
            matches!(attr, LinkXdp::ProgId(program) | LinkXdp::SkbProgId(program) if *program == id)
        }))
    }))
}

/// Creates an isolated TAP or repairs its connection to the bridge. Holding the
/// initial nonpersistent descriptor makes interrupted creation self-cleaning.
pub(super) async fn ensure(
    handle: &Handle,
    bridge_index: u32,
    request: &AttachmentProvisioningRequest<'_>,
    target: &RuntimeTapTarget,
) -> Result<()> {
    let provisioning = target.provisioning.lock().await;
    ensure!(
        *provisioning != TapProvisioning::Closed,
        "TAP launch has released its provisioning target"
    );
    let attachment = request.network.attachment_id;
    let name = host_iface_name(attachment);
    let mut created = None;

    let tap = if let Some(existing) = link(handle, &name).await? {
        ensure!(
            matches_owner(&existing, &name, attachment, target)?,
            "TAP name {name} belongs to another attachment or launch"
        );
        existing
    } else {
        ensure!(
            *provisioning == TapProvisioning::Create,
            "live VM lost its TAP {name}"
        );

        let device = TunTap::builder()
            .mode(Mode::Tap)
            .owner(target.uid)
            .group(target.uid)
            .vnet_hdr(true)
            .create()
            .context("create temporary TAP")?;
        let index = link(handle, device.name())
            .await?
            .context("new TAP disappeared before naming")?
            .header
            .index;

        let mut rename = LinkUnspec::new_with_index(index).name(name.clone()).build();
        rename.attributes.push(LinkAttribute::IfAlias(owner_alias(
            attachment,
            target.launch_id,
        )));
        handle
            .link()
            .set(rename)
            .execute()
            .await
            .context("name and mark owned TAP")?;

        created = Some(device);
        link(handle, &name)
            .await?
            .context("owned TAP disappeared after naming")?
    };
    let index = tap.header.index;

    if *provisioning == TapProvisioning::Create {
        handle
            .link()
            .set(LinkUnspec::new_with_index(index).down().build())
            .execute()
            .await?;
        install_guard(request, target, index)?;
        firewall::ensure(handle, request, target).await?;
    } else {
        ensure!(
            guard_attached(&tap, attachment, target)?,
            "live VM lost the guard for TAP {name}"
        );
        firewall::verify(attachment, target, request.network.address.is_ipv6()).await?;
    }

    handle
        .link()
        .set(
            LinkUnspec::new_with_index(index)
                .mtu(request.network.mtu)
                .controller(bridge_index)
                .up()
                .build(),
        )
        .execute()
        .await
        .context("connect protected TAP to overlay bridge")?;

    if let Some(mut device) = created {
        device
            .set_persistent(true)
            .context("retain TAP for the VMM")?;
    }

    Ok(())
}

/// Loads the TAP ingress guard before bridged traffic can reach the shared classifiers.
fn install_guard(
    request: &AttachmentProvisioningRequest<'_>,
    target: &RuntimeTapTarget,
    index: u32,
) -> Result<()> {
    let policy = guard_policy(request, target)?;
    let path = guard_pin(request.network.attachment_id, target);
    let directory = path
        .parent()
        .context("TAP guard pin directory is missing")?;
    fs::create_dir_all(directory).context("create TAP guard pin directory on bpffs")?;
    remove_pin(&path)?;

    let artifact = BpfObjectResolver::new(crate::config::bpf_artifact_dir()).resolve(GUARD)?;
    let mut loader = aya::EbpfLoader::new();
    loader.override_global("TAP_POLICY", &policy, true);

    let mut bpf = match artifact {
        BpfObject::Embedded { bytes, .. } => loader.load(bytes)?,
        BpfObject::File { path } => loader.load_file(path)?,
    };
    let program: &mut Xdp = bpf
        .program_mut(GUARD)
        .context("TAP guard program is missing")?
        .try_into()?;
    program.load().context("load TAP ingress guard")?;
    let link = program
        .attach_to_if_index(index, XdpMode::Skb)
        .context("attach TAP ingress guard")?;
    let link = FdLink::try_from(program.take_link(link)?)
        .context("TAP guard requires a pinnable XDP link")?;
    link.pin(path)
        .context("retain TAP ingress guard across daemon restart")?;

    Ok(())
}

/// Matches the read-only policy layout in the TAP guard's BPF object.
#[repr(C)]
#[derive(Clone, Copy)]
struct GuardPolicy {
    mac: [u8; 6],
    family: u8,
    egress: u8,
    gateway_mac: [u8; 6],
    address: [u8; 16],
    mask: [u8; 16],
    link_local: [u8; 16],
}

// All fields are byte arrays or bytes, so there is no uninitialized padding.
unsafe impl aya::Pod for GuardPolicy {}

/// Supplies the source addresses and route scope the ingress guard enforces.
fn guard_policy(
    request: &AttachmentProvisioningRequest<'_>,
    target: &RuntimeTapTarget,
) -> Result<GuardPolicy> {
    let mac: [u8; 6] = parse_mac(&request.network.mac)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("TAP MAC must have six bytes"))?;
    let address: IpAddr = request.network.address;
    let width = if address.is_ipv4() { 32 } else { 128 };
    ensure!(
        request.network.prefix <= width && request.network.resolver.is_ipv4() == address.is_ipv4(),
        "TAP address, prefix, and resolver disagree"
    );

    let mut mask = [0; 16];
    for bit in 0..request.network.prefix {
        mask[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
    }

    let mut link_local = [0; 16];
    link_local[..2].copy_from_slice(&[0xfe, 0x80]);
    link_local[8..11].copy_from_slice(&mac[..3]);
    link_local[8] ^= 2;
    link_local[11..13].copy_from_slice(&[0xff, 0xfe]);
    link_local[13..].copy_from_slice(&mac[3..]);

    let mut gateway_mac = [0; 6];
    if target.egress.is_some() {
        let gateway =
            crate::network::naming::host_access_host_iface_name(request.network.network_id);
        let address = fs::read_to_string(format!("/sys/class/net/{gateway}/address"))
            .context("read host gateway MAC before enabling TAP egress")?;
        gateway_mac.copy_from_slice(&parse_mac(address.trim())?);
    }

    Ok(GuardPolicy {
        mac,
        family: if address.is_ipv4() { 4 } else { 6 },
        egress: u8::from(target.egress.is_some()),
        gateway_mac,
        address: address_bytes(address),
        mask,
        link_local,
    })
}

/// Stores both address families in network byte order with the IPv4 value at the front.
fn address_bytes(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V6(address) => address.octets(),
        IpAddr::V4(address) => {
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&address.octets());

            bytes
        }
    }
}

/// Resolves the actual kernel link identity for boot and recovery without changing it.
pub(crate) async fn verify_owned_tap(
    network: &crate::runtime::types::RuntimeNetworkConfig,
    target: &RuntimeTapTarget,
) -> Result<Option<u32>> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
    let attachment = network.attachment_id;
    let name = host_iface_name(attachment);
    let Some(link) = link(&handle, &name).await? else {
        return Ok(None);
    };

    ensure!(
        matches_owner(&link, &name, attachment, target)?,
        "TAP {name} belongs to another attachment or launch"
    );

    ensure!(
        guard_attached(&link, attachment, target)?,
        "TAP {name} ingress guard is missing"
    );
    firewall::verify(attachment, target, network.address.is_ipv6()).await?;

    Ok(Some(link.header.index))
}

/// Releases the launch's TAP after VMM exit. An unrelated link sharing the short
/// name remains untouched.
pub(crate) async fn remove_owned_tap(
    network: &crate::runtime::types::RuntimeNetworkConfig,
    target: &RuntimeTapTarget,
) -> Result<()> {
    let attachment = network.attachment_id;
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
    let name = host_iface_name(attachment);

    if let Some(link) = link(&handle, &name).await?
        && matches_owner(&link, &name, attachment, target)?
    {
        handle
            .link()
            .del(link.header.index)
            .execute()
            .await
            .context("remove owned TAP")?;
    } else {
        let alias = owner_alias(attachment, target.launch_id);
        let remaining = firewall::tap_aliases(&handle).await?;
        ensure!(
            !remaining.contains(&alias),
            "cannot remove firewall for TAP {name} while it exists under another name"
        );
    }

    // Once the TAP is down, a failed pin removal must not leave stale guest rules.
    let pin = remove_pin(&guard_pin(attachment, target));
    let firewall = firewall::remove(network, target).await;

    pin.and(firewall)
}

/// Drops only this launch's BPF link, including after an interrupted setup.
fn remove_pin(path: &std::path::Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove TAP guard pin"),
    }
}
