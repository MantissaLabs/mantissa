use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mantissa_guest::model::{BlockMount, Filesystem, MountOwnership};
use mantissa_volume::catalog::ReplicaKey;
use uuid::Uuid;

use crate::common;

use super::support::{
    ReplicatedVolumeTestDriverLimits, ReplicatedVolumeTestStorageLimits, SavedVolumeDescriptor,
    TestNode, create_replicated_volume_result, replicated_volume_tests_enabled,
    shutdown_replicated_volume_test_cluster, start_replicated_volume_test_cluster_with_node_count,
    start_volume_task_via_public_api, stop_task_via_public_api, wait_for_attached_volume,
    wait_for_detached_volume,
};

#[path = "../common/guest.rs"]
#[allow(dead_code)]
mod guest;

const CAPACITY_BYTES: u64 = 64 * 1024 * 1024;

// Exercises guest flush through Firecracker and replicated ublk, including the
// host and guest filesystem claim checks around both transitions.
local_test!(replicated_volume_guest_flush_survives_vm_termination, {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() || !replicated_volume_tests_enabled()
    {
        return;
    }

    let root = tempfile::tempdir_in("/var/tmp").expect("create replicated-volume test root");
    let (cluster, _states) = start_replicated_volume_test_cluster_with_node_count(
        root.path(),
        3,
        ReplicatedVolumeTestDriverLimits::current(),
        ReplicatedVolumeTestStorageLimits::current(),
    )
    .await
    .expect("start guest storage cluster");

    let result = exercise_guest_writer(&cluster).await;
    let shutdown = shutdown_replicated_volume_test_cluster(cluster).await;

    assert!(
        result.is_ok() && shutdown.is_ok(),
        "guest storage flow: {result:#?}\ncluster shutdown: {shutdown:#?}"
    );
});

/// Transfers a real replicated filesystem from a host mount to one VM and back.
async fn exercise_guest_writer(cluster: &[TestNode]) -> Result<()> {
    let name = "guest-flush";
    let clients = &cluster[0].node.clients.cluster;
    let id = create_replicated_volume_result(&clients.volumes, name, CAPACITY_BYTES).await?;
    let key =
        ReplicaKey::from(&SavedVolumeDescriptor::for_volume(id, 0, CAPACITY_BYTES)?.to_storage()?);
    let host_task = start_volume_task_via_public_api(&clients.task, id, name, "/data").await?;
    let (node_id, mount) = wait_for_attached_volume(cluster, id, Duration::from_secs(90)).await?;
    let writer = cluster
        .iter()
        .find(|node| node.id() == node_id)
        .context("volume writer node is missing")?;
    let launch = Uuid::new_v4();

    ensure!(
        writer
            .node
            .claim_guest_volume_for_test(key, launch)
            .await
            .is_err(),
        "a guest claimed the host-mounted filesystem"
    );
    stop_task_via_public_api(&clients.task, host_task).await?;
    wait_for_detached_volume(cluster, id, &mount, Duration::from_secs(30)).await?;

    let (device, filesystem) = writer.node.claim_guest_volume_for_test(key, launch).await?;
    let guest_result = async {
        ensure!(
            writer
                .node
                .mount_replicated_volume_for_test(key)
                .await
                .is_err(),
            "a host mount displaced the guest writer"
        );
        ensure!(
            writer
                .node
                .claim_guest_volume_for_test(key, Uuid::new_v4())
                .await
                .is_err(),
            "a second guest claimed the same filesystem"
        );

        write_guest_commit(&device, filesystem).await
    }
    .await;

    let release = writer.node.release_guest_volume_for_test(key, launch).await;
    guest_result.and(release)?;
    wait_for_detached_volume(cluster, id, &mount, Duration::from_secs(30)).await?;

    start_volume_task_via_public_api(&clients.task, id, name, "/data").await?;
    let (_, remounted) = wait_for_attached_volume(cluster, id, Duration::from_secs(90)).await?;
    let marker = fs::read(remounted.join("guest-commit")).context("read committed guest write")?;

    ensure!(
        marker == b"committed by guest\n",
        "guest fsync did not survive VM termination"
    );

    Ok(())
}

/// Uses the production guest mount and flush path, then lets the fixture kill
/// the VMM without sending a graceful guest shutdown.
async fn write_guest_commit(device: &Path, filesystem: Uuid) -> Result<()> {
    let drive = "replicated-data";
    let (mut vm, identity) = guest::boot_with_disks(None, None, &[(drive, device)])?;
    let client = guest::ready(&mut vm, &identity).await?;
    let mut configuration = guest::configuration(&vm);
    configuration.command.push("sleep".into());
    configuration.mounts.push(BlockMount {
        drive_id: drive.into(),
        serial: mantissa_guest::drive_serial(&fs::File::open(device)?)?,
        filesystem: Filesystem::Ext4,
        filesystem_uuid: filesystem.to_string(),
        target: "/data".into(),
        read_only: false,
        ownership: Some(MountOwnership {
            uid: 0,
            gid: 2000,
            mode: 0o2770,
        }),
    });

    client.configure(&configuration).await?;
    client.start().await?;
    let result = client
        .exec(
            &["/payload".into(), "commit-volume-probe".into()],
            Duration::from_secs(20),
        )
        .await?;

    ensure!(
        result.exit_code == 0 && !result.timed_out,
        "guest commit failed: {result:?}"
    );

    Ok(())
}
