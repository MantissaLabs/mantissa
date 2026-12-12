use super::*;
use crate::images::SessionDisk;
use crate::images::leases::LeaseState;
use crate::store::local::images::ImageLeaseStore;

impl Fixture {
    /// Give each run its own launch identity while selecting the previous run's disk.
    async fn session_run(
        &self,
        session_id: Uuid,
        restore_run_id: Option<Uuid>,
        command: &str,
    ) -> Result<(RuntimeCreateRequest, ImageOwner)> {
        let mut request = self.request(command).await?;
        request.command = Some(vec![command.into()]);
        request.session_disk = Some(SessionDisk {
            session_id,
            restore_run_id,
            volumes: Default::default(),
        });

        let launch = request.launch.as_ref().context("session launch")?;
        let owner = ImageOwner {
            workload_id: launch.workload_id,
            task_epoch: launch.task_epoch,
            launch_attempt: launch.attempt,
        };

        Ok((request, owner))
    }
}

/// A second VM must read the first run's writes without changing its saved disk.
#[tokio::test]
async fn firecracker_session_restores_a_private_copy_after_restart() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("first runtime")?;
            let session = Uuid::new_v4();
            let (request, first) = fixture
                .session_run(session, None, "write-session-file")
                .await?;
            let handle = backend.create_instance(request).await?;
            start_and_wait_for_exit(backend, &handle, 0).await?;

            let leases = ImageLeaseStore::new(fixture.database.clone())?;
            let retained = leases.list()?.pop().context("retained disk")?;
            assert_eq!(retained.owner, first);
            assert_eq!(retained.state, LeaseState::Retained);
            let early = fixture.images.verify_session_disk(session, first).await;
            assert!(matches!(early, Err(ImageError::Capacity(_))));

            // Simulate a restart after the session took ownership of the disk
            // but before Firecracker recorded that the VM had stopped.
            {
                let instance = backend.instance(&handle)?;
                let mut instance = instance.lock().await;
                backend.save(&mut instance, Stage::Flushed)?;
            }

            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("recovered runtime")?;
            backend.remove_instance(&handle, false, false).await?;
            fixture.images.verify_session_disk(session, first).await?;

            let saved = leases.list()?.pop().context("verified disk")?;
            let LeaseState::Verified(digest) = saved.state else {
                anyhow::bail!("the first disk should be verified before restore");
            };
            let path = fixture
                .config
                .state_root
                .join("images")
                .join(saved.id.to_string())
                .join("application.ext4");
            assert!(path.metadata()?.permissions().readonly());

            // With no runtime left, orphan cleanup must still preserve the verified disk.
            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("second runtime")?;
            let (request, second) = fixture
                .session_run(session, Some(first.workload_id), "edit-session-file")
                .await?;
            let handle = backend.create_instance(request).await?;
            wait_for_pending_flush(backend, &handle).await?;

            // Interrupt shutdown after the flush reply, while the VMM still owns the file.
            {
                let instance = backend.instance(&handle)?;
                let mut instance = instance.lock().await;
                let grace = Duration::from_secs(5);
                let result = backend
                    .guest_status(&instance, Operation::Stop(grace))
                    .await?;
                assert_eq!(result.phase, Phase::Exited);
                assert_eq!(result.exit_code, 0);

                backend.save(&mut instance, Stage::Flushed)?;
            }

            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("runtime after guest flush")?;
            backend.remove_instance(&handle, false, false).await?;
            fixture.images.verify_session_disk(session, second).await?;

            let actual = mantissa_guest::artifact::sha256(&path)?;
            assert_eq!(digest, format!("sha256:{actual}"));
            fixture.images.discard_session_disk(session, first).await?;
            fixture.images.discard_session_disk(session, second).await?;

            Ok(())
        })
        .await
}

/// Stop inspection just after the supervisor reports a natural exit. Recovery must
/// still ask this boot to flush before it can retain the private disk.
async fn wait_for_pending_flush(backend: &FirecrackerRuntimeBackend, handle: &str) -> Result<()> {
    backend.prepare_instance(handle).await?;
    backend.configure_instance_networks(handle, &[]).await?;
    backend.start_instance(handle).await?;

    let instance = backend.instance(handle)?;
    let mut instance = instance.lock().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while instance.state.stage != Stage::AwaitingFlush {
            let status = backend.guest_status(&instance, Operation::Inspect).await?;
            backend.observe(&mut instance, status)?;
        }

        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("wait for a natural exit before guest shutdown")??;

    Ok(())
}

/// Only the original guest can confirm that a successful run flushed its disk.
#[tokio::test]
async fn firecracker_session_recovery_requires_a_live_guest_for_pending_flush() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let session = Uuid::new_v4();
            let backend = active.as_ref().context("first runtime")?;
            let (request, first) = fixture
                .session_run(session, None, "write-session-file")
                .await?;
            let handle = backend.create_instance(request).await?;
            wait_for_pending_flush(backend, &handle).await?;
            assert!(backend.io_endpoint(&handle).await.is_err());

            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("runtime after a natural exit")?;
            let info = backend.inspect_instance(&handle).await?;
            assert_eq!(info.state.exit_code, Some(0));

            backend.remove_instance(&handle, false, false).await?;
            fixture.images.verify_session_disk(session, first).await?;

            let (request, second) = fixture
                .session_run(session, Some(first.workload_id), "edit-session-file")
                .await?;
            let handle = backend.create_instance(request).await?;
            wait_for_pending_flush(backend, &handle).await?;

            // Terminate the VMM after observing exit but before the guest confirms a flush.
            {
                let instance = backend.instance(&handle)?;
                let instance = instance.lock().await;
                backend
                    .owned_process(&instance)?
                    .context("live VMM before flush")?
                    .terminate()
                    .await?;
            }

            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("runtime after losing the guest")?;
            let info = backend.inspect_instance(&handle).await?;
            assert_eq!(info.state.exit_code, None);
            assert!(
                info.state
                    .error
                    .context("missing flush failure")?
                    .contains("flush")
            );

            backend.remove_instance(&handle, false, false).await?;
            assert!(
                fixture
                    .images
                    .verify_session_disk(session, second)
                    .await
                    .is_err()
            );
            fixture.images.verify_session_disk(session, first).await?;
            fixture.images.discard_session_disk(session, first).await?;

            Ok(())
        })
        .await
}

/// Neither a failed application nor a stop requested while it runs may produce a save.
#[tokio::test]
async fn firecracker_session_discards_failed_and_cancelled_runs() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("runtime")?;
            let session = Uuid::new_v4();
            let (request, failed) = fixture
                .session_run(session, None, "write-restart-marker")
                .await?;
            let handle = backend.create_instance(request).await?;
            start_and_wait_for_exit(backend, &handle, 7).await?;
            backend.remove_instance(&handle, false, false).await?;
            assert!(
                fixture
                    .images
                    .verify_session_disk(session, failed)
                    .await
                    .is_err()
            );

            let (request, cancelled) = fixture.session_run(session, None, "sleep").await?;
            let handle = backend.create_instance(request).await?;
            backend.prepare_instance(&handle).await?;
            backend.configure_instance_networks(&handle, &[]).await?;
            backend.start_instance(&handle).await?;
            backend.stop_instance(&handle, None).await?;
            backend.remove_instance(&handle, false, false).await?;
            assert!(
                fixture
                    .images
                    .verify_session_disk(session, cancelled)
                    .await
                    .is_err()
            );

            Ok(())
        })
        .await
}
