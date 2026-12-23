//! Exercise two real publishers with independent kernel maps and the same overlay name.

use super::*;
use crate::common::privileged_networking::run_privileged_test_child;
use anyhow::{Result, ensure};
use mantissa::network::claims::preferred_resolver_address;
use mantissa::network::snat::ownership::domain;
use mantissa::network::types::compute_network_id;
use mantissa::runtime::set::RuntimeSet;
use mantissa::runtime::testing::{IN_MEMORY_RUNTIME_BACKEND_KIND, InMemoryRuntimeBackend};
use mantissa::scheduler::placement::{PlacementConstraint, PlacementConstraintSelector};
use mantissa::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessTransport};
use mantissa_client::config::ClientConfig;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};

const TEST: &str =
    "forwarding::ownership::independent_nodeport_publishers_join_and_withdraw_before_reuse";
const WORKER: &str = "MANTISSA_NODEPORT_OWNER_DIRECTORY";
const NETWORK: &str = "nodeport-ownership-merge";
const CONTROL_PORT: u16 = 26578;
const WITHDRAWAL_SOCKET: &str = "withdrawal.sock";

struct Publisher {
    name: String,
    directory: PathBuf,
    address: Ipv4Addr,
    port: u16,
    client: ClientConfig,
    child: Child,
}

/// Keep the HTTP backend in a real namespace. The workload controller attaches
/// the veth and sets its address during normal service deployment.
fn start_backend(name: String) -> Result<i32> {
    let (ready, pid) = std::sync::mpsc::channel();
    std::thread::spawn(move || -> Result<()> {
        unshare(CloneFlags::CLONE_NEWNET)?;
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, NODEPORT_HTTP_PORT))?;
        ready.send(nix::unistd::gettid().as_raw())?;
        for stream in listener.incoming() {
            let mut stream = stream?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut request = [0; 1024];
            if stream.read(&mut request).is_ok_and(|bytes| bytes > 0) {
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}",
                    name.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        }
        Ok(())
    });
    Ok(pid.recv_timeout(Duration::from_secs(5))?)
}

/// Check admission on both sides of the deadline that the controller recorded for the real flow.
async fn check_withdrawal(
    node: &HeadlessNode,
    network: Uuid,
    previous: Uuid,
    socket: &Path,
) -> Result<()> {
    let Some(deadline) = node
        .registries
        .networks
        .local_snat_withdrawal_deadline_for_test(network, previous)
        .await?
    else {
        // The source endpoint disappears before the controller saves its withdrawal.
        // Leave the request pending until the next check can read the deadline.
        return Ok(());
    };

    let mut reply = UnixStream::connect(socket).await?;
    std::fs::remove_file(socket)?;

    let controller = &node.controllers.networks;
    let before = deadline - Duration::from_nanos(1);
    let bound = controller
        .reconcile_snat_domain_at_for_test(network, before)
        .await?;
    ensure!(
        bound == Some(previous),
        "the publisher changed domains before delayed replies had drained"
    );

    let bound = controller
        .reconcile_snat_domain_at_for_test(network, deadline)
        .await?;
    ensure!(
        bound.is_some_and(|winner| winner < previous),
        "the publisher did not enter the selected domain at the deadline"
    );

    let remaining = deadline.saturating_duration_since(Instant::now());
    let reuse_ns = crate::flow_keys::reuse_delay(libc::IPPROTO_TCP as u8);
    let longest_wait = Duration::from_nanos(reuse_ns + crate::flow_keys::TCP_CLOSE_GRACE_NS);
    ensure!(
        !remaining.is_zero() && remaining <= longest_wait,
        "expected a closed TCP flow with at most {longest_wait:?} left, found {remaining:?}"
    );
    reply.write_u64(remaining.as_nanos().try_into()?).await?;
    Ok(())
}

/// Run one publisher with its own network namespace, BPF maps and overlay address history.
async fn start_worker() -> Result<()> {
    let directory = PathBuf::from(std::env::var_os(WORKER).context("missing publisher directory")?);
    let name = std::fs::read_to_string(directory.join("name"))?;
    let namespace = Netns::open(&name)?;
    nix::sched::setns(&namespace, CloneFlags::CLONE_NEWNET)?;
    unshare(CloneFlags::CLONE_NEWNS)?;
    mount_private_filesystems()?;

    let address = std::fs::read_to_string(directory.join("address"))?;
    let port: u16 = std::fs::read_to_string(directory.join("port"))?.parse()?;
    let listen = format!("{address}:{CONTROL_PORT}");
    let artifacts = privileged_nodeport_artifact_dir().context("missing NodePort programs")?;
    let _config = PrivilegedTestGuard::apply(|config| {
        config.network.wireguard.enabled = false;
        config.network.wireguard.manage_firewall = false;
        config.network.bpf.attach = true;
        artifacts.apply_to(config);
        config.network.advertise_addr = Some(listen.clone());
        config.network.nodeport.enabled = true;
        config.network.nodeport.iface = Some(UPLINK.to_owned());
        config.network.nodeport.ip = Some(address.clone());
    });

    let id = std::fs::read_to_string(directory.join("id"))?.parse()?;
    let db = common::temp_db(&directory.join("state.redb"));
    let keys = HeadlessKeys::new(
        Arc::new(common::fixed_noise_keys(0x11)),
        ed25519_dalek::SigningKey::from_bytes(&[0xA5; 32]),
    );
    let backend = InMemoryRuntimeBackend::with_network_namespace(start_backend(name.clone())?);
    let config = HeadlessConfig {
        local_volume_root: Some(directory.join("volumes")),
        runtime_set: Some(RuntimeSet::singleton(
            IN_MEMORY_RUNTIME_BACKEND_KIND,
            Arc::new(backend),
        )),
        listen_addr: listen.clone(),
        transport: HeadlessTransport::Tcp { addr: listen },
        ..crate::privileged_headless_config()
    };
    let node = HeadlessNode::new_with(db, id, keys, config)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let mut request = node.clients.cluster.networks.create_request();
    let mut spec = request.get().init_spec();
    spec.set_name(NETWORK);
    spec.set_subnet_cidr("10.91.42.0/24");
    spec.init_snat_source_cidrs(1).set(0, "10.91.42.240/29");
    let response = request.send().promise.await?;
    let network = Uuid::from_slice(response.get()?.get_network_id()?)?;
    let mut template =
        crate::privileged_nodeport_task_template(network, &name, &name, NODEPORT_HTTP_PORT, port);
    template.public_source_cidrs = vec!["192.0.2.254/32".to_string()];
    template.execution.placement.constraints = vec![PlacementConstraint::eq(
        PlacementConstraintSelector::NodeId,
        node.id.to_string(),
    )?];
    let service = node
        .controllers
        .services
        .submit_deployment(Uuid::new_v4(), &name, &name, vec![template])
        .await?;
    node.start_local_admin_socket_at(directory.join("admin.sock"))
        .await?;
    let spec = node
        .registries
        .networks
        .get_spec(network)?
        .context("missing overlay")?;
    let resolver = preferred_resolver_address(&spec, node.id)?;
    let previous = domain(&spec);

    std::fs::write(directory.join("token"), node.current_join_token().await?)?;
    std::fs::write(directory.join("resolver"), resolver.to_string())?;
    std::fs::write(directory.join("domain"), previous.to_string())?;

    let withdrawal_socket = directory.join(WITHDRAWAL_SOCKET);
    while !directory.join("stop").exists() {
        if withdrawal_socket.exists() {
            check_withdrawal(&node, network, previous, &withdrawal_socket).await?;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !directory.join("passed").exists() {
        let detail = node
            .registries
            .services
            .get(service)?
            .map(|s| (s.status(), s.status_detail));
        eprintln!(
            "{name} service {detail:?}, sources {:?}, peers {:?}",
            crate::active_source_addresses(&node, network).await,
            node.registries.networks.list_peer_states(Some(network))
        );
    }
    remove_service_via_rpc(&node.clients.cluster.services, service).await;
    node.shutdown().await?;
    Ok(())
}

impl Publisher {
    /// Connect the simulated host to the test's underlay before starting its daemon.
    async fn start(root: &Path, lane: u8, route: &Connection<Route>) -> Result<Self> {
        let directory = root.join(lane.to_string());
        std::fs::create_dir(&directory)?;
        let name = format!("np-merge-{lane}");
        let namespace = Netns::create(&name)?;
        let peer = Connection::<Route>::new_in(&namespace)?;
        let address = Ipv4Addr::new(192, 0, 2, lane);
        let port = 18100 + u16::from(lane);

        route
            .add_link(VethLink::new(&name, UPLINK).peer_netns_fd(&namespace))
            .await?;
        route.set_link_master(name.as_str(), "underlay").await?;
        route.set_link_up(name.as_str()).await?;
        peer.set_link_up("lo").await?;
        peer.add_address_by_name(UPLINK, address.into(), 24).await?;
        peer.set_link_up(UPLINK).await?;
        peer.add_route(
            Ipv4Route::new(Ipv4Addr::UNSPECIFIED, 0).gateway(Ipv4Addr::new(192, 0, 2, 254)),
        )
        .await?;
        namespace.run(|| std::fs::write("/proc/sys/net/ipv4/ip_forward", "1"))??;

        // Fixed node IDs give the two independent overlays distinct DNS resolvers.
        let id = Uuid::from_u128(u128::from(lane));
        std::fs::write(directory.join("id"), id.to_string())?;
        std::fs::write(directory.join("name"), &name)?;
        std::fs::write(directory.join("address"), address.to_string())?;
        std::fs::write(directory.join("port"), port.to_string())?;
        let child = Command::new(std::env::current_exe()?)
            .args(["--exact", TEST, "--nocapture"])
            .env(WORKER, &directory)
            .kill_on_drop(true)
            .spawn()?;
        let client = ClientConfig {
            socket: Some(directory.join("admin.sock")),
            ..Default::default()
        };
        Ok(Self {
            name,
            directory,
            child,
            address,
            port,
            client,
        })
    }

    /// Read actual installed addresses through the node's local control socket.
    async fn sources(&self) -> Result<Vec<String>> {
        let network =
            mantissa_client::networks::inspect_by_id(&self.client, compute_network_id(NETWORK))
                .await?;
        Ok(network.active_snat_addresses.unwrap_or_default())
    }

    /// Ask this publisher to check the admission deadline and report how much real time it skipped.
    async fn check_withdrawal(&self) -> Result<Duration> {
        let listener = UnixListener::bind(self.directory.join(WITHDRAWAL_SOCKET))?;
        let remaining_ns = tokio::time::timeout(Duration::from_secs(30), async {
            let (mut reply, _) = listener.accept().await?;
            reply.read_u64().await
        })
        .await
        .context("wait for the publisher to check its withdrawal deadline")??;
        Ok(Duration::from_nanos(remaining_ns))
    }

    /// Cut membership traffic while leaving the public HTTP path and local admin socket usable.
    async fn disconnect_control_plane(&self) -> Result<()> {
        let ns = Netns::open(&self.name)?;
        let firewall = Connection::<Nftables>::new_in(&ns)?;
        let table = "partition_membership";
        let chain = Chain::new(table, "input")?
            .family(Family::Ip)
            .base(BaseChain::filter(FilterHook::Input, Priority::Filter));
        let incoming = Rule::new(table, "input").family(Family::Ip);
        firewall
            .transaction()
            .add_table(table, Family::Ip)
            .add_chain(chain)
            .add_rule(incoming.clone().match_tcp_sport(CONTROL_PORT).drop())
            .add_rule(incoming.match_tcp_dport(CONTROL_PORT).drop())
            .commit(&firewall)
            .await?;
        Ok(())
    }

    /// Open a new connection through this publisher to the selected service's public port.
    async fn serves(&self, service: &Publisher) -> bool {
        crate::serves(&format!("{}:{}", self.address, service.port), &service.name).await
    }
}

/// Run the cluster in private namespaces so neither a failed assertion nor its
/// cleanup can replace a developer's underlay routes or kernel maps.
async fn exercise_publishers() -> Result<()> {
    let route = isolated_underlay().await?;
    let root = tempfile::tempdir()?;
    let mut a = Publisher::start(root.path(), 1, &route).await?;
    let mut b = Publisher::start(root.path(), 2, &route).await?;
    let result: Result<()> = async {
        ensure!(
            wait_until(
                Duration::from_secs(90),
                Duration::from_millis(150),
                || async { a.serves(&a).await && b.serves(&b).await }
            )
            .await,
            "both independent NodePorts must return their own HTTP payload before joining"
        );

        // A resolver conflict would restart the backends during the ownership check.
        ensure!(
            std::fs::read_to_string(a.directory.join("resolver"))?
                != std::fs::read_to_string(b.directory.join("resolver"))?,
            "publishers must start with distinct DNS resolver addresses"
        );

        let previous = a.sources().await?;
        ensure!(
            previous.len() == 1 && b.sources().await? == previous,
            "both publishers must actually serve traffic using the same address"
        );
        let winner = std::fs::read_to_string(a.directory.join("domain"))?
            < std::fs::read_to_string(b.directory.join("domain"))?;
        let (retained, migrating) = if winner { (&a, &b) } else { (&b, &a) };
        let last_request = Instant::now();
        ensure!(
            migrating.serves(migrating).await,
            "establish a real TCP flow immediately before joining"
        );

        let join = ClientConfig {
            anchor: Some(format!("{}:{CONTROL_PORT}", a.address)),
            join_token: Some(std::fs::read_to_string(a.directory.join("token"))?),
            ..b.client.clone()
        };
        mantissa_client::nodes::join(&join).await?;
        ensure!(
            wait_until(
                Duration::from_secs(45),
                Duration::from_millis(100),
                || async {
                    migrating
                        .sources()
                        .await
                        .is_ok_and(|sources| sources.is_empty())
                }
            )
            .await,
            "the displaced publisher must withdraw its real source endpoint"
        );
        ensure!(
            retained.serves(retained).await,
            "clients of the surviving publisher must still receive its payload"
        );

        ensure!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(150),
                || async {
                    mantissa_client::services::list::inspect_service_row(
                        &retained.client,
                        &migrating.name,
                    )
                    .await
                    .is_ok()
                }
            )
            .await,
            "the selected publisher must know the other service before checking its public port"
        );
        ensure!(
            !retained.serves(migrating).await,
            "the selected overlay must not route to a backend still draining its old history"
        );

        let remaining = migrating.check_withdrawal().await?;
        let elapsed = last_request.elapsed();
        let reuse_delay =
            Duration::from_nanos(crate::flow_keys::reuse_delay(libc::IPPROTO_TCP as u8));
        ensure!(
            elapsed + remaining >= reuse_delay,
            "the last TCP request was {elapsed:?} ago, but only {remaining:?} remained of its {reuse_delay:?} reuse delay"
        );

        ensure!(
            wait_until(
                Duration::from_secs(90),
                Duration::from_millis(250),
                || async {
                    migrating
                        .sources()
                        .await
                        .is_ok_and(|sources| !sources.is_empty() && sources != previous)
                        && migrating.serves(migrating).await
                }
            )
            .await,
            "the migrated publisher must resume with a different address and its original payload"
        );
        ensure!(
            retained.serves(retained).await,
            "both services must still route to the correct backend"
        );
        ensure!(
            wait_until(
                Duration::from_secs(60),
                Duration::from_millis(250),
                || async { retained.serves(migrating).await && migrating.serves(retained).await }
            )
            .await,
            "both publishers must forward across the merged overlay to the other node's backend"
        );

        let evicted = std::fs::read_to_string(migrating.directory.join("id"))?.parse()?;
        let isolated_sources = migrating.sources().await?;
        migrating.disconnect_control_plane().await?;
        mantissa_client::nodes::evict(&retained.client, evicted).await?;
        ensure!(
            migrating.serves(migrating).await,
            "an isolated evictee can still receive client traffic"
        );
        ensure!(
            retained.serves(retained).await,
            "the survivor must keep serving during forced eviction"
        );
        ensure!(
            migrating.sources().await? == isolated_sources && retained.sources().await? == previous,
            "forced eviction must leave the two active publishers on disjoint addresses"
        );
        Ok(())
    }
    .await;

    if result.is_ok() {
        for node in [&a, &b] {
            std::fs::write(node.directory.join("passed"), "")?;
        }
    }
    std::fs::write(a.directory.join("stop"), "")?;
    std::fs::write(b.directory.join("stop"), "")?;
    let statuses = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(a.child.wait(), b.child.wait())
    })
    .await
    .context("stop both publisher processes")?;
    ensure!(
        statuses.0?.success() && statuses.1?.success(),
        "a publisher process failed"
    );
    result
}

local_test!(
    independent_nodeport_publishers_join_and_withdraw_before_reuse,
    {
        if privileged_nodeport_artifact_dir().is_none() {
            return;
        }
        if std::env::var_os(WORKER).is_some() {
            start_worker()
                .await
                .expect("run one isolated NodePort publisher");
        } else if std::env::var_os(TEST_CHILD).is_some() {
            exercise_publishers()
                .await
                .expect("exercise NodePort across independent allocation histories");
        } else {
            // Both workers have private network namespaces, BPF mounts and in-memory
            // workload runtimes. They can run alongside tests that share Docker.
            run_privileged_test_child(TEST, TEST_CHILD);
        }
    }
);
