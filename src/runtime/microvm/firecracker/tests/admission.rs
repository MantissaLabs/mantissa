use super::*;

/// Exhausted host identities reject a launch before a writable disk or runtime record is created.
#[tokio::test]
async fn firecracker_runtime_limits_instances_without_leaking_private_disks() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let result = async {
        let first = backend
            .create_instance(fixture.request("first-instance").await?)
            .await?;
        let second = backend
            .create_instance(fixture.request("second-instance").await?)
            .await?;
        let refused = backend
            .create_instance(fixture.request("exhausted-range").await?)
            .await;
        let leases =
            crate::store::local::images::ImageLeaseStore::new(fixture.database.clone())?.list()?;

        ensure!(
            refused.is_err(),
            "exhausted host identities admitted another instance"
        );
        ensure!(
            fixture.store.list()?.len() == 2 && leases.len() == 2,
            "rejected launch allocated a private disk or runtime ownership"
        );

        let (removed, repeated) = tokio::join!(
            backend.remove_instance(&first, true, false),
            backend.remove_instance(&first, true, false),
        );
        removed?;
        repeated?;
        let replacement = backend
            .create_instance(fixture.request("first-instance").await?)
            .await?;
        backend.remove_instance(&first, true, false).await?;

        ensure!(
            backend.inspect_instance(&replacement).await?.name == "first-instance",
            "late removal of an old instance removed its replacement"
        );
        backend.remove_instance(&second, true, false).await?;
        backend.remove_instance(&replacement, true, false).await?;

        Ok(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}
