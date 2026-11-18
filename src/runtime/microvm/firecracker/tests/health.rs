use std::os::fd::OwnedFd;

use procfs::process::{ProcState, Process};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

use super::*;
use crate::runtime::microvm::firecracker::lifecycle::GUEST_CONTROL_GRACE;

/// Recovers one interrupted guest connection and fences the same boot after a sustained outage.
#[tokio::test]
async fn firecracker_runtime_recovers_or_fences_unreachable_guest_control() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let request = fixture.request("guest-control-outage").await?;
    let handle = backend.create_instance(request).await?;
    let instance = backend.instance(&handle)?;

    let result = async {
        backend.prepare_instance(&handle).await?;
        backend.configure_instance_networks(&handle, &[]).await?;
        backend.start_instance(&handle).await?;

        let saved = fixture.store.get(handle.parse()?)?.context("saved boot")?;
        let identity = saved.process.context("saved VMM process")?;
        let pid = i32::try_from(identity.pid)?;
        let process = Process::new(pid)?;
        let pid = Pid::from_raw(pid).context("test VMM PID")?;
        let vmm = pidfd_open(pid, PidfdFlags::empty())?;

        pause_vmm(&process, &vmm).await?;
        let observation = backend.inspect_instance(&handle).await;
        ensure!(
            matches!(observation, Err(RuntimeError::GuestControlUnavailable(_))),
            "first guest control failure should leave the VMM available for reconnection: {observation:?}"
        );

        pidfd_send_signal(&vmm, Signal::CONT)?;
        let info = backend.inspect_instance(&handle).await?;
        ensure!(info.state.running == Some(true), "original guest must recover");
        ensure!(
            instance.lock().await.guest_unreachable_since.is_none(),
            "a successful status request must clear the outage timer"
        );

        pause_vmm(&process, &vmm).await?;
        {
            // Advance the first failure time without waiting for the production grace period.
            let mut instance = instance.lock().await;
            instance.guest_unreachable_since =
                Some(tokio::time::Instant::now() - GUEST_CONTROL_GRACE);
        }

        let info = backend.inspect_instance(&handle).await?;
        ensure!(info.status == "dead", "expired outage must stop the VMM: {info:?}");
        ensure!(info.state.exit_code.is_none(), "no application exit was confirmed");
        ensure!(backend.owned_slots()?.len() == 1, "cleanup still owns the slot");

        let stopped = fixture.store.get(saved.launch_id)?.context("saved stop")?;
        let state = State::decode(&stopped.backend_state)?;
        ensure!(stopped.process.is_none(), "stopped boot must clear its VMM identity");
        ensure!(
            state.stage == Stage::Stopped && state.error.contains("Guest control unavailable"),
            "the guest control failure must survive another inspection or daemon restart"
        );

        let instance = instance.lock().await;
        ensure!(
            process::members(&instance.paths.cgroup)?.is_empty(),
            "a terminal inspection must confirm VMM death"
        );

        Ok::<_, anyhow::Error>(())
    }
    .await;

    fixture.cleanup(&backend).await?;
    result
}

/// Waits for the VMM to stop before inspection can race a final guest reply.
async fn pause_vmm(process: &Process, vmm: &OwnedFd) -> Result<()> {
    pidfd_send_signal(vmm, Signal::STOP)?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while process.stat()?.state()? != ProcState::Stopped {
            tokio::task::yield_now().await;
        }

        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("wait for the VMM to stop responding")??;

    Ok(())
}
