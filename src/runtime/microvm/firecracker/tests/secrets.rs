use crate::runtime::records::{ResolvedSecretFile, RuntimeSecretFiles};

use super::*;

/// Delivers an environment secret and a read-only file through the real runtime
/// without placing their bytes in the shared local runtime record.
#[tokio::test]
async fn firecracker_runtime_projects_launch_secrets() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend.clone()));
    let mut request = fixture.request("secret-projection").await?;
    request.command = Some(vec!["check-launch-secrets".into()]);
    request.required_features = vec![SECRET_FILES.into()];
    request.env_vars = Some(vec!["PASSWORD=test-environment-value".into()].into());
    request.secret_files = Some(RuntimeSecretFiles {
        node_id: fixture.node_id,
        entries: Arc::from([ResolvedSecretFile {
            bytes: b"test-file-value".to_vec().into(),
            target: "/run/credentials/launch".into(),
            mode: 0o440,
            uid: 2000,
            gid: 3000,
        }]),
    });

    let result = async {
        let reference = runtimes.create_instance(request).await?;
        runtimes.prepare_instance(&reference).await?;
        runtimes
            .configure_instance_networks(&reference, &[])
            .await?;
        runtimes.start_instance(&reference).await?;

        let exit = tokio::time::timeout(Duration::from_secs(5), async {
            let mut poll = tokio::time::interval(Duration::from_millis(25));

            loop {
                poll.tick().await;
                let info = runtimes.inspect_instance(&reference).await?;
                if let Some(exit) = info.state.exit_code {
                    return Ok::<_, RuntimeError>(exit);
                }
            }
        })
        .await
        .context("guest did not report its secret check result")??;
        ensure!(exit == 0, "guest secret check exited with {exit}");

        let records = fixture.store.list()?;
        let record = records
            .first()
            .context("expected one local runtime record")?;
        let recovery = String::from_utf8_lossy(&record.backend_state);
        ensure!(
            !recovery.contains("test-file-value") && !recovery.contains("test-environment-value"),
            "runtime recovery state contains secret values"
        );
        ensure!(
            record.attachments.is_empty(),
            "secret file became a host attachment"
        );

        Ok(())
    }
    .await;

    result.and(fixture.cleanup(&backend).await)
}
