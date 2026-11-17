use std::net::{IpAddr, SocketAddr};

use futures::TryStreamExt;
use rtnetlink::packet_route::neighbour::NeighbourState;
use rtnetlink::{Handle, LinkBridge, LinkDummy, LinkUnspec, LinkVeth};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::network::attachment::{AttachmentProvisioner, AttachmentProvisioningRequest};
use crate::network::bpf::{NetworkBpfManager, NetworkInterfaceContext, overlay_bpf_program_specs};
use crate::network::lb::{BackendAddress, BpfLoadBalancer};
use crate::network::naming::{
    bridge_name, host_access_host_iface_name, host_access_peer_iface_name, host_iface_name,
};
use crate::network::types::{
    BpfAttachPoint, NetworkDriver, NetworkSpecDraft, NetworkSpecValue,
    compute_network_attachment_id,
};

use super::*;

const APPLICATION_PORT: u16 = 18081;
const HOST_CONTROL_PORT: u16 = 18082;

/// Exercises the bridge and VIP paths to a real guest, then distinguishes a
/// repairable bridge detachment from loss of the VMM's TAP device.
#[tokio::test]
async fn firecracker_runtime_configures_taps_and_detects_deleted_link() -> Result<()> {
    if !enabled() || std::env::var_os("MANTISSA_RUN_GUEST_NETWORK_TESTS").is_none() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let mut request = fixture.request("overlay-application").await?;
    let workload = request
        .launch
        .as_ref()
        .context("test workload identity")?
        .workload_id;
    request.networks = [
        ("198.18.21.2", "198.18.21.1", "02:11:22:33:44:01", 24),
        ("fd42:180:21::2", "fd42:180:21::1", "02:11:22:33:44:02", 64),
    ]
    .into_iter()
    .map(|(address, resolver, mac, prefix)| {
        let network_id = Uuid::new_v4();
        let attachment_id = compute_network_attachment_id(workload, network_id);

        Ok(RuntimeNetworkConfig {
            network_id,
            attachment_id,
            host_interface: host_iface_name(attachment_id),
            address: address.parse()?,
            prefix,
            mac: mac.into(),
            mtu: 1450,
            resolver: resolver.parse()?,
        })
    })
    .collect::<Result<Vec<_>>>()?;
    let networks = request.networks.clone();
    let control_endpoint = SocketAddr::new(networks[0].resolver, HOST_CONTROL_PORT);
    request.command = Some(vec!["serve-overlay".into(), control_endpoint.to_string()]);
    request.required_features = vec![NETWORK_ATTACHMENTS.into()];

    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
    let provisioner = AttachmentProvisioner::new()?;
    let bpf = NetworkBpfManager::new()?;
    let mut links = Vec::new();
    let mut interfaces = Vec::new();
    let mut vips = Vec::new();

    // Exercise nftables installation without sending traffic outside the test networks.
    if std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() == "1" {
        let uplink = format!("egress{:08x}", networks[0].network_id.as_u128() as u32);
        handle
            .link()
            .add(LinkDummy::new(&uplink).build())
            .execute()
            .await?;
        links.push(link_index(&handle, &uplink).await?);
        fixture.config.egress = Some(MicrovmEgressConfig {
            network_id: networks[0].network_id,
            uplink,
            destinations: vec!["198.51.100.0/24".into()],
        });
    }

    let backend = fixture.backend().await;
    let result = async {
        let backend = backend
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error:#}"))?;
        let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend.clone()));
        let vm = runtimes.create_instance(request).await?;
        runtimes.prepare_instance(&vm).await?;
        let mut prepared_targets = Vec::new();

        for network in &networks {
            let bridge = bridge_name(network.network_id);
            handle
                .link()
                .add(LinkBridge::new(&bridge).build())
                .execute()
                .await?;
            let bridge_index = link_index(&handle, &bridge).await?;
            links.push(bridge_index);

            handle
                .link()
                .set(LinkUnspec::new_with_index(bridge_index).up().build())
                .execute()
                .await?;
            let host = host_access_host_iface_name(network.network_id);
            let peer = host_access_peer_iface_name(network.network_id);
            handle
                .link()
                .add(LinkVeth::new(&host, &peer).build())
                .execute()
                .await?;
            let host_index = link_index(&handle, &host).await?;
            links.push(host_index);
            let peer_index = link_index(&handle, &peer).await?;

            handle
                .link()
                .set(
                    LinkUnspec::new_with_index(peer_index)
                        .controller(bridge_index)
                        .up()
                        .build(),
                )
                .execute()
                .await?;
            handle
                .link()
                .set(LinkUnspec::new_with_index(host_index).up().build())
                .execute()
                .await?;
            let mut address = handle
                .address()
                .add(host_index, network.resolver, network.prefix);

            if network.resolver.is_ipv6() {
                address.message_mut().header.flags |=
                    rtnetlink::packet_route::address::AddressHeaderFlags::Nodad;
            }

            address.execute().await?;

            let target = runtimes
                .network_attachment_target(&vm, network.network_id)
                .await?
                .context("VM did not grant its reserved TAP target")?;
            provisioner
                .ensure_attachment(&AttachmentProvisioningRequest {
                    bridge_name: &bridge,
                    network,
                    attachment_target: &target,
                })
                .await?;
            prepared_targets.push(target);

            let ports = NetworkInterfaceContext::new(network.network_id, bridge, "")
                .with_attachment_host_ifnames([&network.host_interface]);
            interfaces.push(ports.clone());
            vips.push(program_test_vip(&handle, &bpf, &ports, network, host_index).await?);
        }

        // Keep a host socket open so the guest must pass the firewall probe
        // before serving any application connections.
        let _host_socket = TcpListener::bind(control_endpoint).await?;
        runtimes.configure_instance_networks(&vm, &networks).await?;
        runtimes.start_instance(&vm).await?;

        for network in &networks {
            check_response(network.address).await?;
        }

        for vip in vips {
            check_response(vip).await?;
        }

        let network = &networks[0];
        let index = link_index(&handle, &network.host_interface).await?;
        handle
            .link()
            .set(LinkUnspec::new_with_index(index).controller(0).build())
            .execute()
            .await?;
        let target = runtimes
            .network_attachment_target(&vm, network.network_id)
            .await?
            .context("running guest lost its attachment target")?;
        let bridge = bridge_name(network.network_id);
        provisioner
            .ensure_attachment(&AttachmentProvisioningRequest {
                bridge_name: &bridge,
                network,
                attachment_target: &target,
            })
            .await?;

        ensure!(
            link_index(&handle, &network.host_interface).await? == index,
            "bridge repair replaced the guest's live TAP"
        );
        check_response(network.address).await?;

        handle.link().del(index).execute().await?;
        let info = runtimes.inspect_instance(&vm).await?;

        ensure!(
            info.state.running == Some(false),
            "VM was still running after its TAP was deleted"
        );
        ensure!(
            info.state.exit_code.is_none(),
            "lost TAP should require a new launch"
        );

        runtimes.remove_instance(&vm, false, false).await?;
        let stale = provisioner
            .ensure_attachment(&AttachmentProvisioningRequest {
                bridge_name: &bridge,
                network,
                attachment_target: &prepared_targets[0],
            })
            .await;
        ensure!(
            stale.is_err(),
            "a stale preparation target recreated the deleted TAP"
        );

        Ok(())
    }
    .await;

    let mut bpf_cleanup = Ok(());

    for ports in interfaces {
        bpf_cleanup = bpf.teardown_network(&ports).await.and(bpf_cleanup);
    }

    let cleanup = match backend {
        Ok(backend) => fixture.cleanup(&backend).await,
        Err(_) => Ok(()),
    };

    for index in links.into_iter().rev() {
        handle.link().del(index).execute().await?;
    }

    result.and(bpf_cleanup).and(cleanup)
}

/// Sends host connections through the same TC translation and backend map used by service DNS.
async fn program_test_vip(
    handle: &Handle,
    bpf: &NetworkBpfManager,
    ports: &NetworkInterfaceContext,
    network: &RuntimeNetworkConfig,
    host_index: u32,
) -> Result<IpAddr> {
    let (subnet, vip) = if network.address.is_ipv4() {
        ("198.18.21.0/24", "198.18.21.8")
    } else {
        ("fd42:180:21::/64", "fd42:180:21::8")
    };
    let vip = vip.parse()?;
    let vip_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x08];
    let mut programs = overlay_bpf_program_specs();
    programs.retain(|program| program.attach_point() != BpfAttachPoint::VxlanXdp);
    let mut spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: format!("tap-test-{}", network.network_id),
        description: String::new(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: subnet.into(),
        vni: 1,
        mtu: network.mtu,
        sealed: false,
        bpf_programs: programs,
    });
    spec.id = network.network_id;

    bpf.ensure_network(&spec, ports).await?;
    let mac = network
        .mac
        .split(':')
        .map(|octet| u8::from_str_radix(octet, 16))
        .collect::<std::result::Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("test guest MAC must have six octets"))?;
    BpfLoadBalancer::new().sync_vip(
        network.network_id,
        vip,
        vip_mac,
        &[BackendAddress {
            ip: network.address,
            mac,
        }],
    )?;
    handle
        .neighbours()
        .add(host_index, vip)
        .link_local_address(&vip_mac)
        .state(NeighbourState::Permanent)
        .execute()
        .await?;

    Ok(vip)
}

/// Looks up the test-owned kernel link so cleanup does not use a guessed index.
async fn link_index(handle: &Handle, name: &str) -> Result<u32> {
    let mut links = handle.link().get().match_name(name.to_owned()).execute();
    let link = links
        .try_next()
        .await?
        .with_context(|| format!("test link {name} is missing"))?;

    Ok(link.header.index)
}

/// Waits for the guest process to listen before asserting the actual TCP reply.
async fn check_response(address: IpAddr) -> Result<()> {
    let endpoint = SocketAddr::new(address, APPLICATION_PORT);
    let mut stream = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(stream) = TcpStream::connect(endpoint).await {
                break stream;
            }

            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .with_context(|| format!("guest TCP endpoint {endpoint} did not respond"))?;
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut reply)).await??;

    ensure!(
        reply == b"guest overlay\n",
        "unexpected reply from guest endpoint {endpoint}"
    );

    Ok(())
}
