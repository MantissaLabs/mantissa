use super::*;

/// Reports a failed boot before cleanup and removes the expired VM during daemon recovery.
#[tokio::test]
async fn firecracker_startup_deadline_stops_a_boot_without_a_verified_guest() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let mut request = fixture.request("startup-deadline").await?;
    request.startup_deadline = StartupDeadline::after(Duration::ZERO);

    let error = backend
        .create_instance(request.clone())
        .await
        .expect_err("expired launch cannot allocate a disk");

    assert_eq!(
        error,
        RuntimeError::StartupTimeout("preparing the runtime instance")
    );
    assert!(fixture.store.list()?.is_empty());

    request.startup_deadline = StartupDeadline::default();
    let handle = backend.create_instance(request).await?;
    let launch = async {
        backend.prepare_instance(&handle).await?;
        let instance = backend.instance(&handle)?;
        {
            let mut instance = instance.lock().await;
            // Make the authenticated handshake fail consistently while the VMM remains alive.
            instance.state.guest_build = "f".repeat(64);
            instance.deadline = StartupDeadline::after(Duration::from_secs(2));
        }

        let boot = backend.configure_instance_networks(&handle, &[]);
        let inspect = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let info = backend.inspect_instance("startup-deadline").await?;
                if info.status == "booting" {
                    return Ok::<_, RuntimeError>(info);
                }

                tokio::task::yield_now().await;
            }
        });
        let (boot, inspect) = tokio::join!(boot, inspect);

        let info = inspect.context("inspect should return while the VM is booting")??;
        assert_eq!(info.state.running, Some(false));
        assert_eq!(
            boot,
            Err(RuntimeError::StartupTimeout("booting the microVM"))
        );

        let info = backend.inspect_instance(&handle).await?;
        assert_eq!(info.status, "failed");
        assert_eq!(
            info.state.error.as_deref(),
            Some("Workload startup deadline exceeded while booting the microVM")
        );
        assert!(info.state.exit_code.is_none());
        assert!(backend.start_instance(&handle).await.is_err());
        assert_eq!(backend.owned_slots()?.len(), 1);

        Ok::<_, anyhow::Error>(())
    }
    .await;
    if launch.is_err() {
        fixture.cleanup(&backend).await?;
    }
    launch?;

    drop(backend);
    fixture.reopen_images();
    let backend = fixture.backend().await?;

    assert!(matches!(
        backend.inspect_instance(&handle).await,
        Err(RuntimeError::NotFound(_))
    ));
    assert!(backend.owned_slots()?.is_empty());
    fixture.cleanup(&backend).await
}
