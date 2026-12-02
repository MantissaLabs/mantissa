use super::{
    CLIENT_IP, NODEPORT_HTTP_PORT, NODEPORT_HTTP_REMAP_PORT, PUBLIC_IP, SECOND_ALLOWED_IP,
    TEST_CHILD, connect_external_client, connect_from, get_from_external_client, ingress_endpoints,
    isolate_publisher, read_http_reply, start_ipv4_publisher,
};
use crate::common;
use crate::common::convergence::wait_until;
use crate::common::privileged_networking::{
    create_nodeport_network, delete_privileged_network, privileged_test_network,
    privileged_test_subnet, run_isolated_privileged_test,
};
use crate::{
    privileged_nodeport_artifact_dir, privileged_nodeport_task_template, remove_service_via_rpc,
    wait_for_service_status,
};
use aya::maps::MapData;
use mantissa::network::types::NetworkStatus;
use mantissa::server::headless::HeadlessNode;
use mantissa::services::types::{ServiceStatus, TaskTemplateSpecValue};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

enum RefreshFailure {
    OverlayVips,
    NodePortBackends,
    ReadOnlySourceRules,
}

impl RefreshFailure {
    /// Interrupt the chosen refresh step and return the diagnostic that identifies it.
    fn apply(self, network_id: Uuid) -> (Option<UnreadablePin>, &'static str) {
        let root = Path::new("/sys/fs/bpf/mantissa");
        match self {
            RefreshFailure::OverlayVips => {
                // Discovery scans both families. The overlay controller can keep maintaining
                // the IPv4 network while discovery fails to read the IPv6 pin.
                let pin = root.join(network_id.to_string()).join("LB_VIPS_V6");
                (Some(UnreadablePin::create(pin)), "read VIP map")
            }
            RefreshFailure::NodePortBackends => {
                let pin = root.join("nodeport/NODEPORT_BACKENDS");
                (
                    Some(UnreadablePin::create(pin)),
                    "open NodePort backend table index",
                )
            }
            RefreshFailure::ReadOnlySourceRules => {
                freeze_source_rules(&root.join("nodeport/NODEPORT_SOURCE_RULES"));
                (None, "remove NodePort source rule")
            }
        }
    }
}

/// Keep the maps in use by the packet hooks while making the publisher's map lookup fail.
/// Restoring the pin allows the publisher to retry against the same kernel state.
struct UnreadablePin {
    path: PathBuf,
    original: Option<PathBuf>,
}

impl UnreadablePin {
    /// Put a directory at the pin path inside the test's private bpffs mount.
    fn create(path: PathBuf) -> Self {
        let original = path.exists().then(|| path.with_file_name("saved_map"));
        if let Some(saved) = &original {
            std::fs::rename(&path, saved).expect("save the live map");
        }
        std::fs::create_dir(&path).expect("make the pin unreadable as a map");

        Self { path, original }
    }

    /// Return the pin to the state the publisher saw before the failed deployment.
    fn restore(self) {
        std::fs::remove_dir(&self.path).expect("remove the test directory");
        if let Some(saved) = self.original {
            std::fs::rename(saved, self.path).expect("restore the forwarding map");
        }
    }
}

/// Make the kernel reject writes through the publisher's existing rule map descriptor.
/// The old rule stays in the map, so this test exercises withdrawal through socket ownership.
fn freeze_source_rules(pin: &Path) {
    const BPF_MAP_FREEZE: libc::c_uint = 22;
    let map = MapData::from_pin(pin).expect("open the live source rules");
    let map_fd = map.fd().as_fd().as_raw_fd() as u32;

    // BPF_MAP_FREEZE reads only the map descriptor from its attribute buffer.
    let result =
        unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_FREEZE, &map_fd, size_of_val(&map_fd)) };
    assert_eq!(
        result,
        0,
        "freeze the source rules: {}",
        io::Error::last_os_error()
    );
}

/// Deploy a service that accepts both test clients before the firewall update.
async fn deploy_service(
    node: &HeadlessNode,
    network: Uuid,
    name: &str,
    port: u16,
) -> (Uuid, TaskTemplateSpecValue) {
    let services = &node.controllers.services;
    let mut template =
        privileged_nodeport_task_template(network, "echo", name, NODEPORT_HTTP_PORT, port);
    template.public_source_cidrs =
        vec![format!("{CLIENT_IP}/32"), format!("{SECOND_ALLOWED_IP}/32")];
    let id = services
        .submit_deployment(Uuid::new_v4(), name, name, vec![template.clone()])
        .await
        .expect("deploy the service with both client addresses");

    assert!(
        wait_for_service_status(services, id, ServiceStatus::Running, WAIT).await,
        "{name} should finish deploying before its firewall rule changes"
    );
    (id, template)
}

/// Keep both packet hooks live while making a map unavailable to the publisher. A service
/// whose grant was withdrawn must stop serving even if the old backend still answers.
async fn check_failed_tightening(test_name: &str, failure: RefreshFailure) {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(test_name, TEST_CHILD);
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("connect the client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_nodeport_network(
        &node,
        privileged_test_network(
            "policy-refresh",
            "Firewall updates during a forwarding error",
            &privileged_test_subnet(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await;

    let (payments, mut template) =
        deploy_service(&node, network.id, "payments", NODEPORT_HTTP_PORT).await;
    let (reports, _) = deploy_service(&node, network.id, "reports", NODEPORT_HTTP_REMAP_PORT).await;
    let payments_address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_PORT));
    let reports_address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_REMAP_PORT));

    let serves = |source, address, name: &str| {
        get_from_external_client(&client, source, address).is_ok_and(|reply| reply.contains(name))
    };
    assert!(
        wait_until(WAIT, POLL, || async {
            serves(CLIENT_IP.into(), payments_address, "payments")
                && serves(CLIENT_IP.into(), reports_address, "reports")
        })
        .await,
        "both services must have a live external grant before the update"
    );

    let connection = client
        .run(|| connect_from(SocketAddr::from((CLIENT_IP, 0)), payments_address))
        .expect("enter the client namespace")
        .expect("establish a connection under the original rule");

    let (unreadable_pin, expected_error) = failure.apply(network.id);

    // Let any refresh that opened its maps before the fault finish under the old manifest.
    // The failed update must start while the publisher still serves the broader rule.
    node.controllers
        .networks
        .refresh_publication(network.id)
        .await;
    assert!(
        serves(CLIENT_IP.into(), payments_address, "payments"),
        "the old rule should still serve while its manifest is selected"
    );

    let new_manifest = Uuid::new_v4();
    template.public_source_cidrs = vec![format!("{SECOND_ALLOWED_IP}/32")];
    node.controllers
        .services
        .submit_deployment(new_manifest, "payments", "payments", vec![template])
        .await
        .expect("tighten the payments rule");
    node.controllers
        .networks
        .refresh_publication(network.id)
        .await;

    assert!(
        wait_until(WAIT, POLL, || async {
            ingress_endpoints(&node, payments, false)
                .await
                .expect("read the failed publication")
                .iter()
                .any(|endpoint| {
                    !endpoint.ready
                        && endpoint.applied_source_cidrs.is_none()
                        && endpoint
                            .detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains(expected_error))
                })
        })
        .await,
        "payments should report the failed update and clear its applied rule: {:?}",
        ingress_endpoints(&node, payments, false).await
    );

    assert!(
        serves(CLIENT_IP.into(), reports_address, "reports"),
        "reports still has its selected rule"
    );

    let denied = get_from_external_client(&client, CLIENT_IP.into(), payments_address)
        .expect_err("the failed refresh must revoke the previous payments grant");
    assert!(
        matches!(
            denied.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused)
        ),
        "a fresh connection from the removed range should be dropped or refused: {denied:#}"
    );
    assert!(
        read_http_reply(connection, payments_address).is_err(),
        "the old connection must also stop receiving payments replies"
    );

    if let Some(pin) = unreadable_pin {
        pin.restore();
        assert!(
            wait_until(WAIT, POLL, || async {
                ingress_endpoints(&node, payments, true)
                    .await
                    .expect("read the recovered publication")
                    .iter()
                    .any(|endpoint| endpoint.applied_manifest_id == Some(new_manifest))
            })
            .await,
            "a retry should publish the selected manifest"
        );
        assert!(
            serves(SECOND_ALLOWED_IP.into(), payments_address, "payments"),
            "the retained client should reach payments after recovery"
        );
    } else {
        // A frozen map stays read-only. Retrying the bind must leave the socket closed
        // while the old grant is still in the rule map.
        node.controllers
            .networks
            .refresh_publication(network.id)
            .await;
    }
    assert!(
        get_from_external_client(&client, CLIENT_IP.into(), payments_address).is_err(),
        "the retry must keep the removed client out"
    );

    for service in [payments, reports] {
        remove_service_via_rpc(&node.clients.cluster.services, service).await;
    }
    delete_privileged_network(&node, network.id).await;
}

local_test!(nodeport_revokes_the_old_rule_when_preparation_fails, {
    check_failed_tightening(
        "forwarding::policy_updates::nodeport_revokes_the_old_rule_when_preparation_fails",
        RefreshFailure::NodePortBackends,
    )
    .await;
});

local_test!(nodeport_revokes_the_old_rule_when_discovery_fails, {
    check_failed_tightening(
        "forwarding::policy_updates::nodeport_revokes_the_old_rule_when_discovery_fails",
        RefreshFailure::OverlayVips,
    )
    .await;
});

local_test!(nodeport_releases_the_socket_if_revocation_fails, {
    check_failed_tightening(
        "forwarding::policy_updates::nodeport_releases_the_socket_if_revocation_fails",
        RefreshFailure::ReadOnlySourceRules,
    )
    .await;
});
