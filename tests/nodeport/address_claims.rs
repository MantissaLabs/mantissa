use super::*;
use mantissa::network::claims::AddressRegistry;
use mantissa::network::types::{NetworkStatus, compute_network_id};
use mantissa::store::replicated::networks::open_network_address_store;
use mantissa_store::database::Database;

/// Enables the real bridge and NodePort programs for the duration of a traffic test.
fn enable_forwarding() -> Option<PrivilegedTestGuard> {
    let artifacts = privileged_nodeport_artifact_dir()?;
    Some(PrivilegedTestGuard::apply(|config| {
        config.network.wireguard.enabled = false;
        config.network.wireguard.manage_firewall = false;
        config.network.bpf.attach = true;
        artifacts.apply_to(config);
        config.network.nodeport.enabled = true;
        config.network.nodeport.iface = Some("lo".into());
        config.network.nodeport.ip = Some(Ipv4Addr::LOCALHOST.to_string());
    }))
}

/// Keeps a second publisher's claims on a separate disk until the test reconnects it.
struct IsolatedPublisher {
    _directory: tempfile::TempDir,
    store: mantissa::store::replicated::networks::NetworkAddressStore,
    addresses: AddressRegistry,
}

impl IsolatedPublisher {
    /// Opens the same address registry a second node would use while disconnected.
    fn new(node: Uuid) -> anyhow::Result<Self> {
        let directory = tempdir()?;
        let db = Arc::new(Database::create(directory.path().join("remote.redb"))?);
        let store = open_network_address_store(db, node)?;
        let addresses = AddressRegistry::new(store.clone());
        Ok(Self {
            _directory: directory,
            store,
            addresses,
        })
    }

    /// Applies the remote registers through the same delta operation as anti-entropy.
    async fn reconnect(&self, node: &HeadlessNode) -> anyhow::Result<()> {
        let (claims, tombstones) = self.store.load_all_regs()?;
        node.stores
            .network_addresses
            .apply_delta_chunk_update_mst(claims, tombstones)
            .await?;
        Ok(())
    }
}

/// Requests a fresh connection so an old keep-alive socket cannot hide a change of backend.
async fn serves(address: &str, body: &str) -> bool {
    http_get(address)
        .await
        .is_ok_and(|response| response.contains(body))
}

// Payments and search prefer the same VIP on this overlay. Give each a chance to publish in
// isolation, then exchange the claims and check what a client actually receives on each port.
local_test!(
    nodeport_withdraws_a_vip_claimed_on_both_sides_of_a_partition,
    {
        let Some(_config) = enable_forwarding() else {
            return;
        };
        let node = create_privileged_node().await;
        let mut network =
            privileged_test_network("claims", "", &privileged_test_subnet(), 1450, Vec::new());
        network.name = "nodeport-address-claims".into();
        network.id = compute_network_id(&network.name);
        let network = create_nodeport_network(&node, network, NetworkStatus::Ready).await;
        let services = &node.controllers.services;
        let payments_port = NODEPORT_HTTP_PORT;
        let search_port = NODEPORT_HTTP_REMAP_PORT;
        let reports_port = NODEPORT_UDP_PORT;
        for (name, port) in [("payments", payments_port), ("reports", reports_port)] {
            deploy_privileged_nodeport_service(
                services,
                name,
                network.id,
                name,
                payments_port,
                port,
            )
            .await
            .expect("deploy the service on the first publisher");
        }

        let payments = format!("127.0.0.1:{payments_port}");
        let reports = format!("127.0.0.1:{reports_port}");
        assert!(
            wait_until(
                Duration::from_secs(90),
                Duration::from_millis(100),
                || async {
                    serves(&payments, "payments").await && serves(&reports, "reports").await
                }
            )
            .await,
            "payments and reports should each reach their own backend before reconciliation"
        );

        let local = AddressRegistry::new(node.stores.network_addresses.clone());
        let old = local
            .service(&network, "payments.payments")
            .await
            .expect("read the payments claim")
            .expect("payments must have a VIP")
            .address;
        let stable = local
            .service(&network, "reports.reports")
            .await
            .expect("read the reports claim")
            .expect("reports must have a VIP");
        let cached = format!("{old}:{payments_port}");
        assert!(
            serves(&cached, "payments").await,
            "the cached VIP should initially reach payments"
        );

        let remote = IsolatedPublisher::new(Uuid::new_v4()).expect("open the isolated publisher");
        let issued = remote
            .addresses
            .assign_services(&network, ["search.search".to_owned()].into_iter())
            .await
            .expect("issue the remote service VIP");
        assert_eq!(
            issued["search.search"].address, old,
            "the isolated publisher must have issued the same VIP"
        );

        remote
            .reconnect(&node)
            .await
            .expect("apply the remote address claims");
        deploy_privileged_nodeport_service(
            services,
            "search",
            network.id,
            "search",
            payments_port,
            search_port,
        )
        .await
        .expect("deploy search after learning its remote claim");

        let search = format!("127.0.0.1:{search_port}");
        assert!(
            wait_until(
                Duration::from_secs(90),
                Duration::from_millis(100),
                || async {
                    serves(&payments, "payments").await
                        && serves(&search, "search").await
                        && serves(&reports, "reports").await
                }
            )
            .await,
            "all three public ports should reach their own backends after reconciliation"
        );
        assert_eq!(
            local
                .service(&network, "reports.reports")
                .await
                .expect("read the committed address"),
            Some(stable)
        );
        assert!(
            http_get(&cached).await.is_err(),
            "cached answers for the disputed VIP must stop forwarding"
        );
        delete_privileged_network(&node, network.id).await;
    }
);

/// Returns the runtime ID only after the backend has a ready attachment on this overlay.
fn ready_instance(node: &HeadlessNode, network: Uuid, service: &str) -> Option<String> {
    node.registries
        .networks
        .list_attachments(Some(network))
        .expect("read network attachments")
        .into_iter()
        .find(|row| row.service_name.as_deref() == Some(service) && row.is_ready())
        .map(|row| row.instance_id)
}

// A running container keeps the DNS configuration it received at launch. Reconcile a real
// resolver conflict and wait for a replacement instance to answer through the same public port.
local_test!(
    nodeport_keeps_a_service_reachable_after_its_resolver_moves,
    {
        let Some(_config) = enable_forwarding() else {
            return;
        };
        let node = create_privileged_node().await;
        let network = create_nodeport_network(
            &node,
            privileged_test_network(
                "resolver-claims",
                "Resolver reconciliation",
                &privileged_test_subnet(),
                1450,
                Vec::new(),
            ),
            NetworkStatus::Ready,
        )
        .await;
        let service = "backend";
        let port = NODEPORT_HTTP_PORT;
        deploy_privileged_nodeport_service(
            &node.controllers.services,
            service,
            network.id,
            service,
            port,
            port,
        )
        .await
        .expect("deploy the backend before its resolver moves");

        let endpoint = format!("127.0.0.1:{port}");
        assert!(
            wait_until(Duration::from_secs(90), Duration::from_millis(100), || {
                serves(&endpoint, service)
            })
            .await
        );
        let initial = ready_instance(&node, network.id, service).expect("find the initial runtime");
        let local = AddressRegistry::new(node.stores.network_addresses.clone());
        let old = local
            .resolver(&network, node.id)
            .await
            .expect("read the local resolver claim")
            .expect("local resolver");
        let vip = local
            .service(&network, "backend.backend")
            .await
            .expect("read the backend claim")
            .expect("backend VIP");
        let other_node = (0..)
            .map(Uuid::from_u128)
            .find(|candidate| {
                *candidate != node.id
                    && mantissa::network::claims::preferred_resolver_address(&network, *candidate)
                        .expect("compute a remote resolver preference")
                        == old
            })
            .expect("find another node with the same resolver preference");

        let remote = IsolatedPublisher::new(other_node).expect("open the isolated publisher");
        assert_eq!(
            remote
                .addresses
                .resolver(&network, other_node)
                .await
                .expect("read the committed address"),
            Some(old)
        );

        remote
            .reconnect(&node)
            .await
            .expect("apply the remote address claims");
        node.controllers
            .networks
            .schedule_spec_change(network.id)
            .await;

        assert!(
            wait_until(
                Duration::from_secs(120),
                Duration::from_millis(100),
                || async {
                    ready_instance(&node, network.id, service)
                        .is_some_and(|instance| instance != initial)
                        && serves(&endpoint, service).await
                }
            )
            .await,
            "a replacement runtime should serve the public port with the new resolver configured"
        );
        let replacement = local
            .resolver(&network, node.id)
            .await
            .expect("read the reconciled resolver claim")
            .expect("replacement resolver");
        assert_ne!(replacement, old);
        assert_eq!(
            local
                .service(&network, "backend.backend")
                .await
                .expect("read the committed address"),
            Some(vip)
        );
        delete_privileged_network(&node, network.id).await;
    }
);
