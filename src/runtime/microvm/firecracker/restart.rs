use anyhow::Context;

use super::*;

pub(super) struct BootConfiguration {
    pub configuration: Configuration,
    pub boot: PreparedBoot,
    pub egress: Option<MicrovmEgressConfig>,
    pub deadline: StartupDeadline,
}

impl FirecrackerRuntimeBackend {
    /// Reuses the handle and disk for an authorized retry or interrupted boot preparation.
    pub(super) async fn reuse_instance(
        &self,
        instance: &mut Instance,
        request: RuntimeCreateRequest,
        mut boot: BootConfiguration,
    ) -> Result<String> {
        ensure!(
            request.gpu_device_ids.as_deref().unwrap_or_default() == instance.record.gpu_device_ids,
            "microVM retry changed the reserved GPUs"
        );

        if instance.state.startup_failed {
            // The manager resolves the owned handle on conflict so it can finish rollback.
            return Err(
                RuntimeError::backend(Some(409), "expired microVM startup owns this name").into(),
            );
        }

        let launch = request
            .launch
            .as_ref()
            .context("microVM launch identity is missing")?;
        let saved_attempt = instance.state.attempt;
        let same_attempt = launch.attempt == saved_attempt;
        let stage = instance.state.stage;
        let needs_configuration = stage == Stage::Created && instance.configuration.is_none();

        if same_attempt {
            let interrupted_preparation =
                matches!(stage, Stage::Stopping | Stage::Stopped) && instance.state.awaiting_start;
            if !needs_configuration && !interrupted_preparation {
                return Err(RuntimeError::backend(Some(409), "microVM name already exists").into());
            }
        } else {
            let is_next_attempt = launch.previous_attempt == Some(saved_attempt)
                && saved_attempt.checked_add(1) == Some(launch.attempt);
            let can_replace_boot = match stage {
                Stage::Stopped => true,
                Stage::Running | Stage::Stopping => instance.state.exit_code.is_some(),
                _ => false,
            };

            ensure!(
                is_next_attempt && can_replace_boot,
                "microVM still belongs to a different launch attempt"
            );
        }

        ensure!(
            request.reservation == Some(instance.record.resources)
                && launch.slot_ids == instance.record.slot_ids
                && boot.boot.reference == instance.state.boot_reference
                && boot.boot.files.manifest_digest == instance.state.boot_manifest,
            "microVM retry changed the admitted resources or boot bundle"
        );

        let image = instance
            .image
            .as_ref()
            .context("private application disk is unavailable")?;
        let RuntimeImage::Prepared(requested_image) = &request.image else {
            anyhow::bail!("microVM retry requires a prepared application disk");
        };
        ensure!(
            requested_image.cache_entry == image.cache_entry,
            "microVM retry changed the application image"
        );
        ensure!(
            request.session_disk.as_ref() == image.session_disk.as_deref(),
            "microVM retry changed the session disk source"
        );

        boot.configuration.application.serial =
            mantissa_guest::drive_serial(&File::open(&image.disk_path)?)?;
        boot.configuration.validate()?;

        let mut state = instance.state.clone();
        state.attempt = launch.attempt;
        state.tty = boot.configuration.tty;
        let tools = self.tools()?;
        ensure!(
            tools.bytes.saturating_add(64 * 1024) <= instance.record.reserved_storage_bytes,
            "retry exceeds the reserved Firecracker storage"
        );
        state.executable_digest = tools.digest.clone();
        state.egress = boot.egress;
        state.networks = request
            .networks
            .into_iter()
            .map(|config| state::Network {
                config,
                link_index: 0,
            })
            .collect();
        state.volumes = request
            .block_volumes
            .iter()
            .map(|volume| volume.key)
            .collect();

        if same_attempt && needs_configuration {
            ensure!(
                self.owned_process(instance)?.is_none(),
                "unconfigured microVM unexpectedly owns a process"
            );
            self.install_boot(
                instance,
                state,
                instance.paths.clone(),
                instance.record.boot_generation,
            )?;
        } else {
            self.replace_boot(instance, state).await?;
        }

        instance.boot = Some(boot.boot);
        instance.configuration = Some(boot.configuration);
        instance.deadline = boot.deadline;
        instance.volume_requests = request.block_volumes;

        Ok(instance.record.runtime.handle.clone())
    }

    /// Stops the old VM and releases its devices before saving the next boot record.
    pub(super) async fn replace_boot(
        &self,
        instance: &mut Instance,
        state: State,
    ) -> RuntimeResult<()> {
        let generation = instance
            .record
            .boot_generation
            .checked_add(1)
            .ok_or_else(|| failure("microVM boot generations exhausted"))?;
        let paths = Paths::new(
            &self.inner.config,
            self.inner.node_id,
            instance.record.launch_id,
            generation,
        )
        .map_err(failure)?;

        self.stop(instance, None).await.map_err(cleanup_pending)?;
        self.cleanup_boot(instance).await.map_err(cleanup_pending)?;

        self.install_boot(instance, state, paths, generation)
            .map_err(cleanup_pending)
    }

    /// Commits the new boot before handing out its paths or authorizing TAP creation.
    fn install_boot(
        &self,
        instance: &mut Instance,
        mut state: State,
        paths: Paths,
        generation: u64,
    ) -> RuntimeResult<()> {
        state.stage = Stage::Created;
        state.awaiting_start = true;
        state.startup_failed = false;
        state.host_boot_id = self.inner.host_boot_id;
        state.guest_pid = 0;
        state.exit_code = None;
        state.error.clear();
        for network in &mut state.networks {
            network.link_index = 0;
        }

        let mut record = instance.record.clone();
        record.boot_generation = generation;
        record.owned_paths = paths.owned_paths();
        record.attachments.clear();
        record.backend_state = state.encode();
        self.inner.store.put(&record).map_err(failure)?;

        instance.state = state;
        instance.record = record;
        instance.paths = paths;
        instance.guest_unreachable_since = None;
        instance.tap_provisioning = Arc::new(Mutex::new(TapProvisioning::Create));

        Ok(())
    }

    /// Releases only the stopped boot's resources so an authorized retry can keep its disk.
    pub(super) async fn cleanup_boot(&self, instance: &mut Instance) -> RuntimeResult<()> {
        if self.owned_process(instance).map_err(failure)?.is_some() {
            return Err(failure("VMM must stop before releasing its boot resources"));
        }

        // Close old TAP targets before releasing the jail that those targets refer to.
        *instance.tap_provisioning.lock().await = TapProvisioning::Closed;
        for network in &instance.state.networks {
            let target = instance.tap_target(network.config.network_id);
            crate::network::attachment::remove_owned_tap(&network.config, &target)
                .await
                .map_err(failure)?;
        }

        let paths = instance.paths.clone();
        tokio::task::spawn_blocking(move || host::cleanup(&paths))
            .await
            .map_err(failure)?
            .map_err(failure)?;

        instance.recovered_boot = None;
        instance.boot = None;

        self.release_launch_volumes(instance).await
    }
}

/// Preserves launch intent while the previous VMM or its devices still need cleanup.
pub(super) fn cleanup_pending(error: RuntimeError) -> RuntimeError {
    RuntimeError::CleanupPending(error.to_string())
}
