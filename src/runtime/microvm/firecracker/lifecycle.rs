use anyhow::Context;

use super::*;

/// Gives a running guest several reconciliation passes to recover its control connection.
pub(super) const GUEST_CONTROL_GRACE: Duration = Duration::from_secs(15);

pub(super) enum Mutation {
    Prepare,
    Configure(Vec<RuntimeNetworkConfig>),
    Start,
    Stop(Option<Duration>),
    ReleaseStoppedBoot,
    Remove(bool),
}

impl FirecrackerRuntimeBackend {
    /// Serializes mutations for one instance while unrelated VMs continue independently.
    pub(super) async fn apply(
        &self,
        instance: &mut Instance,
        operation: Mutation,
    ) -> RuntimeResult<()> {
        if instance.removed {
            return match operation {
                Mutation::Remove(_) => Ok(()),
                _ => Err(RuntimeError::NotFound(
                    instance.record.runtime.handle.clone(),
                )),
            };
        }

        if instance.state.startup_failed
            && matches!(
                operation,
                Mutation::Prepare | Mutation::Configure(_) | Mutation::Start
            )
        {
            return Err(failure(&instance.state.error));
        }

        let result = match operation {
            Mutation::Prepare => self.prepare(instance).await,
            Mutation::Configure(networks) => self.configure(instance, &networks).await,
            Mutation::Start => self.start(instance).await,
            Mutation::Stop(timeout) => self.stop(instance, timeout).await,
            Mutation::ReleaseStoppedBoot if instance.state.stage == Stage::Stopped => {
                self.cleanup_boot(instance).await
            }
            Mutation::ReleaseStoppedBoot => {
                Err(failure("microVM must stop before releasing its boot"))
            }
            Mutation::Remove(force) => self.remove(instance, force).await,
        };

        if let Err(error @ (RuntimeError::StartupTimeout(_) | RuntimeError::StartupFailed(_))) =
            &result
        {
            instance.state.startup_failed = true;
            instance.state.awaiting_start = false;
            instance.state.error = error.to_string();
            instance.configuration = None;
            self.save(instance, instance.state.stage)?;
        }

        result
    }

    /// Creates the bounded jail and VMM API before any guest workload can run.
    async fn prepare(&self, instance: &mut Instance) -> RuntimeResult<()> {
        let deadline = instance.deadline;
        if instance.state.stage != Stage::Running {
            deadline.check("preparing the runtime instance")?;
        }

        if matches!(
            instance.state.stage,
            Stage::Prepared | Stage::Configured | Stage::Starting | Stage::Running
        ) {
            self.owned_process(instance)
                .map_err(failure)?
                .ok_or_else(|| failure("prepared VMM has exited"))?;
            return Ok(());
        }

        if instance.state.stage != Stage::Created {
            return Err(failure(
                "interrupted microVM preparation requires cleanup and a new launch",
            ));
        }

        let image = instance
            .image
            .clone()
            .ok_or_else(|| failure("application disk is unavailable"))?;
        let boot = instance
            .boot
            .clone()
            .ok_or_else(|| failure("boot files are unavailable"))?;
        let tools = self.tools()?;
        self.save(instance, Stage::Preparing)?;
        self.prepare_volumes(instance).await?;
        deadline.check("preparing runtime volumes")?;

        let paths = instance.paths.clone();
        let uid = instance.state.uid;
        let jail = host::Jail {
            uid,
            resources: instance.record.resources,
            gpus: instance.record.gpu_device_ids.clone(),
        };

        // The blocking jail operation owns its mounts until it returns. Cleanup must
        // wait for it even if the deadline expires while a filesystem call is in progress.
        tokio::task::spawn_blocking(move || {
            host::prepare(&paths, &tools, &image, &boot, jail, deadline)
        })
        .await
        .map_err(failure)?
        .map_err(|error| error.downcast::<RuntimeError>().unwrap_or_else(failure))?;

        let api = api::Api::new(&instance.paths.root.join("api.sock"))?;
        let expected_version = mantissa_guest::artifact::release()
            .map_err(failure)?
            .firecracker;
        deadline
            .run("waiting for the VMM API", async {
                loop {
                    if let Ok(info) = api.inspect().await {
                        if info.id != instance.paths.id
                            || info.vmm_version != expected_version
                            || info.state != "Not started"
                        {
                            return Err(failure("VMM API identity or initial state is incorrect"));
                        }

                        return Ok(());
                    }

                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await??;

        let (identity, _process) = OwnedProcess::discover(
            self.inner.host_boot_id,
            uid,
            &instance.paths.root,
            &instance.paths.cgroup,
        )
        .map_err(failure)?
        .ok_or_else(|| failure("jailer API is ready without an owned VMM process"))?;
        instance.record.process = Some(identity);
        self.save(instance, Stage::Preparing)?;
        let actual_digest =
            mantissa_guest::artifact::sha256(&instance.paths.root.join("firecracker"))
                .map_err(failure)?;

        if actual_digest != instance.state.executable_digest {
            return Err(failure(
                "jailed Firecracker executable does not match the verified host tool",
            ));
        }

        deadline.check("preparing the VMM")?;
        self.save(instance, Stage::Prepared)
    }

    /// Boots verified files and delivers configuration while keeping the application stopped.
    async fn configure(
        &self,
        instance: &mut Instance,
        networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        let booted = matches!(
            instance.state.stage,
            Stage::Configured | Stage::Starting | Stage::Running
        );

        if !instance
            .state
            .networks
            .iter()
            .map(|network| &network.config)
            .eq(networks)
        {
            let reason = "microVM network settings changed, a new launch is required";

            if booted {
                self.stop_for_attachment_change(instance, reason).await?;
            }

            return Err(failure(reason));
        }

        if booted {
            self.refresh(instance).await?;

            if instance.state.stage == Stage::Stopped {
                return Err(failure(
                    "microVM stopped before its attachments could be refreshed",
                ));
            }

            return Ok(());
        }

        if instance.state.stage != Stage::Prepared {
            return Err(failure(
                "microVM must be prepared before guest configuration",
            ));
        }

        let deadline = instance.deadline;
        deadline.check("checking runtime attachments")?;
        self.owned_process(instance)
            .map_err(failure)?
            .ok_or_else(|| failure("VMM exited before configuration"))?;
        deadline
            .run(
                "checking runtime volumes",
                self.check_launch_volumes(instance),
            )
            .await??;
        *deadline
            .run(
                "waiting for TAP provisioning",
                instance.tap_provisioning.lock(),
            )
            .await? = TapProvisioning::Repair;

        for index in 0..instance.state.networks.len() {
            let network = &instance.state.networks[index].config;
            let target = instance.tap_target(network.network_id);
            let link_index = deadline
                .run(
                    "checking runtime networks",
                    crate::network::attachment::verify_owned_tap(network, &target),
                )
                .await?
                .map_err(failure)?
                .ok_or_else(|| failure("reserved microVM TAP is missing"))?;
            instance.state.networks[index].link_index = link_index;
        }

        self.save(instance, Stage::Booting)?;
        let configuration = instance
            .configuration
            .take()
            .ok_or_else(|| failure("plaintext launch configuration is no longer available"))?;
        let endpoint = self.endpoint(instance);
        deadline
            .run(
                "booting the microVM",
                self.boot_guest(instance, networks, &configuration, &endpoint),
            )
            .await?
            .map_err(|error| RuntimeError::StartupFailed(error.to_string()))?;
        self.save(instance, Stage::Configuring)?;

        let operation = async {
            let Reply::SandboxReady(sandbox_ready) = self
                .inner
                .guests
                .request(endpoint.clone(), Operation::CheckSandbox)
                .await?
            else {
                return Err(failure("unexpected guest sandbox reply"));
            };

            let gpu = configuration.gpu_count > 0;
            self.inner.sandbox_for(gpu).record_guest_check(
                self.inner
                    .images
                    .selected_guest_reference(gpu)
                    .ok()
                    .as_deref(),
                &instance.state.boot_reference,
                &instance.state.boot_manifest,
                sandbox_ready,
            );

            if configuration.sandbox.is_some() && !sandbox_ready {
                return Err(failure(
                    "guest kernel could not enforce the requested sandbox policy",
                ));
            }

            match self
                .inner
                .guests
                .request(endpoint, Operation::Configure(Box::new(configuration)))
                .await?
            {
                Reply::Configured => {
                    deadline.check("configuring the guest")?;
                    self.save(instance, Stage::Configured)
                }
                _ => Err(failure("unexpected guest configuration reply")),
            }
        };
        deadline.run("configuring the guest", operation).await?
    }

    /// Configures the VMM and waits for its verified supervisor under the caller's deadline.
    async fn boot_guest(
        &self,
        instance: &Instance,
        networks: &[RuntimeNetworkConfig],
        configuration: &Configuration,
        endpoint: &Endpoint,
    ) -> RuntimeResult<()> {
        let api = api::Api::new(&instance.paths.root.join("api.sock"))?;
        let resources = instance.record.resources;
        let arguments = mantissa_guest::boot_arguments(&instance.paths.id).map_err(failure)?;
        let application_drive = mantissa_guest::model::APPLICATION_DRIVE_ID;
        let application_path = format!("/drives/{application_drive}");

        for (path, value) in [
            (
                "/machine-config",
                serde_json::json!({
                    "vcpu_count": resources.vcpus,
                    "mem_size_mib": resources.guest_memory_bytes / (1024 * 1024),
                    "smt": false,
                    "track_dirty_pages": false,
                }),
            ),
            (
                "/boot-source",
                serde_json::json!({
                    "kernel_image_path": "/boot/kernel",
                    "initrd_path": "/boot/initramfs.cpio",
                    "boot_args": arguments,
                }),
            ),
            (
                application_path.as_str(),
                serde_json::json!({
                    "drive_id": application_drive,
                    "path_on_host": "/application.ext4",
                    "is_root_device": false,
                    "is_read_only": false,
                    "cache_type": "Writeback",
                    "io_engine": "Sync",
                }),
            ),
            (
                "/vsock",
                serde_json::json!({
                    "guest_cid": instance.state.cid,
                    "uds_path": "/vsock",
                }),
            ),
        ] {
            api.put(path, &value).await?;
        }

        for mount in &configuration.mounts {
            let drive = &mount.drive_id;
            let path = format!("/drives/{drive}");
            let settings = serde_json::json!({
                "drive_id": drive,
                "path_on_host": format!("/{drive}"),
                "is_root_device": false,
                "is_read_only": mount.read_only,
                "cache_type": "Writeback",
                "io_engine": "Sync",
            });
            api.put(&path, &settings).await?;
        }

        for (index, network) in networks.iter().enumerate() {
            let nic = format!("net{index}");
            let path = format!("/network-interfaces/{nic}");
            let settings = serde_json::json!({
                "iface_id": nic,
                "host_dev_name": network.host_interface,
                "guest_mac": network.mac,
            });
            api.put(&path, &settings).await?;
        }

        api.attach_gpus(&instance.record.gpu_device_ids).await?;

        let boot = instance
            .boot
            .as_ref()
            .ok_or_else(|| failure("boot files are unavailable"))?;
        self.inner
            .images
            .verify_boot_approval(boot)
            .await
            .map_err(failure)?;

        api.put(
            "/actions",
            &serde_json::json!({ "action_type": "InstanceStart" }),
        )
        .await?;

        let ready = loop {
            match self
                .inner
                .guests
                .request(endpoint.clone(), Operation::Inspect)
                .await
            {
                Ok(Reply::Status(status)) => break status,
                Ok(_) => return Err(failure("unexpected guest readiness reply")),
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        };

        if ready.phase != Phase::AwaitingConfiguration {
            return Err(failure("new guest has already accepted a configuration"));
        }

        Ok(())
    }

    /// Inspects first so an uncertain previous start can never execute the application twice.
    async fn start(&self, instance: &mut Instance) -> RuntimeResult<()> {
        if !matches!(
            instance.state.stage,
            Stage::Configured | Stage::Starting | Stage::Running
        ) {
            return Err(failure(
                "microVM guest is not configured for application start",
            ));
        }

        let deadline = if instance.state.stage == Stage::Running {
            StartupDeadline::default()
        } else {
            instance.deadline
        };
        let operation = async {
            self.owned_process(instance)
                .map_err(failure)?
                .ok_or_else(|| failure("VMM exited before application start"))?;
            self.check_launch_networks(instance).await?;
            self.check_launch_volumes(instance).await?;

            let observed = self.guest_status(instance, Operation::Inspect).await?;
            let started = if observed.phase == Phase::Configured {
                deadline.check("starting the guest application")?;
                instance.state.awaiting_start = false;
                self.save(instance, Stage::Starting)?;
                self.guest_status(instance, Operation::Start).await?
            } else {
                observed
            };

            deadline.check("starting the guest application")?;
            self.observe(instance, started)
        };
        deadline
            .run("starting the guest application", operation)
            .await?
    }

    /// Preserves confirmed exits and stops a verified VMM when guest control cannot recover.
    pub(super) async fn refresh(&self, instance: &mut Instance) -> RuntimeResult<()> {
        if instance.state.startup_failed
            || matches!(
                instance.state.stage,
                Stage::Created | Stage::Stopped | Stage::Removing | Stage::Conflict
            )
        {
            return Ok(());
        }

        if matches!(instance.state.stage, Stage::AwaitingFlush | Stage::Flushed) {
            return self.stop(instance, None).await;
        }

        let process = self.owned_process(instance).map_err(failure)?;
        if instance.state.stage == Stage::Stopping {
            return self.finish_stop(instance, process).await;
        }

        let Some(process) = process else {
            if instance.state.exit_code.is_none() && instance.state.error.is_empty() {
                instance.state.error = "VMM exited without a confirmed application result".into();
            }

            return self.save(instance, Stage::Stopped);
        };

        if instance.state.exit_code.is_some()
            || !matches!(
                instance.state.stage,
                Stage::Configured | Stage::Starting | Stage::Running
            )
        {
            return Ok(());
        }

        if let Err(error) = self.check_launch_networks(instance).await {
            return self
                .stop_for_attachment_change(instance, &error.to_string())
                .await;
        }
        if let Err(error) = self.check_launch_volumes(instance).await {
            return self
                .stop_for_attachment_change(instance, &error.to_string())
                .await;
        }

        match self.guest_status(instance, Operation::Inspect).await {
            Ok(status) => {
                instance.guest_unreachable_since = None;
                self.observe(instance, status)?;
                if instance.state.stage == Stage::AwaitingFlush {
                    return self.stop(instance, None).await;
                }

                Ok(())
            }
            Err(error @ RuntimeError::GuestControlUnavailable(_))
                if matches!(instance.state.stage, Stage::Starting | Stage::Running) =>
            {
                let since = instance
                    .guest_unreachable_since
                    .get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() < GUEST_CONTROL_GRACE {
                    return Err(error);
                }

                instance.state.error = format!("{error} after reconnect attempts")
                    .chars()
                    .take(1024)
                    .collect();
                self.save(instance, Stage::Stopping)?;
                self.finish_stop(instance, Some(process)).await
            }
            Err(error) => Err(error),
        }
    }

    /// Stops a guest whose network or volume is no longer usable. Reconcile
    /// can replace it even if the application confirms exit during shutdown.
    async fn stop_for_attachment_change(
        &self,
        instance: &mut Instance,
        reason: &str,
    ) -> RuntimeResult<()> {
        self.stop(instance, Some(Duration::ZERO)).await?;
        instance.state.exit_code = None;
        instance.state.error = reason.into();

        self.save(instance, Stage::Stopped)
    }

    /// Requires the original TAPs and admitted egress policy before application
    /// start or adoption. Firecracker retains the old descriptors after link deletion.
    async fn check_launch_networks(&self, instance: &Instance) -> RuntimeResult<()> {
        let networks = &instance.state.networks;
        let configured = self.egress_for(networks.iter().map(|network| network.config.network_id));

        if configured != instance.state.egress.as_ref() {
            return Err(failure(
                "microVM egress policy changed, a new launch is required",
            ));
        }

        for network in networks {
            let target = instance.tap_target(network.config.network_id);
            let link = crate::network::attachment::verify_owned_tap(&network.config, &target)
                .await
                .map_err(failure)?;

            if link != Some(network.link_index) {
                return Err(failure(
                    "microVM lost its original TAP, a new launch is required",
                ));
            }
        }

        Ok(())
    }

    /// Confirms process death before callers can detach disks or release the host identity.
    pub(super) async fn stop(
        &self,
        instance: &mut Instance,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        self.discover_interrupted_spawn(instance).await?;
        let process = self.owned_process(instance).map_err(failure)?;

        if instance.state.stage == Stage::Stopped && process.is_none() {
            return Ok(());
        }

        let maximum = Duration::from_secs(self.inner.config.stop_timeout_secs);
        match instance.state.stage {
            Stage::Flushed | Stage::Stopping => {}
            Stage::AwaitingFlush => {
                // The connection identifies the boot. Require the same PID and
                // result before trusting the supervisor's reply for this disk.
                let expected = Status {
                    phase: Phase::Exited,
                    pid: instance.state.guest_pid,
                    exit_code: 0,
                };

                // Storage can fail while the guest flushes its filesystems.
                // Verify the writer and device again before accepting success.
                let flushed = if process.is_some()
                    && self.stop_guest(instance, maximum).await == Some(expected)
                {
                    self.check_launch_volumes(instance).await
                } else {
                    Err(failure("guest did not confirm the filesystem flush"))
                };

                match flushed {
                    Ok(()) => self.save(instance, Stage::Flushed)?,
                    Err(error) => {
                        instance.state.exit_code = None;
                        instance.state.error = error.to_string();
                        self.save(instance, Stage::Stopping)?;
                    }
                }
            }
            Stage::Configured | Stage::Starting | Stage::Running if process.is_some() => {
                self.save(instance, Stage::Stopping)?;
                let grace = timeout.unwrap_or(maximum).min(maximum);

                if let Some(status) = self.stop_guest(instance, grace).await {
                    instance.state.guest_pid = status.pid;
                    instance.state.exit_code = Some(status.exit_code);
                    self.save(instance, Stage::Stopping)?;
                } else if instance.state.exit_code.is_none() && !instance.state.startup_failed {
                    instance.state.error =
                        "guest did not confirm application shutdown before VMM termination".into();
                }
            }
            _ => self.save(instance, Stage::Stopping)?,
        }

        self.finish_stop(instance, process).await
    }

    /// Wait for the supervisor to finish all descendants and flush the guest filesystems.
    /// A timeout or disconnect leaves the host without confirmation.
    async fn stop_guest(&self, instance: &Instance, grace: Duration) -> Option<Status> {
        let request = self.guest_status(instance, Operation::Stop(grace));
        match tokio::time::timeout(grace, request).await {
            Ok(Ok(status)) if status.phase == Phase::Exited => Some(status),
            _ => None,
        }
    }

    /// Identify the launch that allocated the private disk. Replacing a VM's
    /// boot can advance the launch attempt while keeping that same disk.
    fn disk_owner(instance: &Instance) -> crate::images::ImageOwner {
        crate::images::ImageOwner {
            workload_id: instance.record.workload_id,
            task_epoch: instance.record.task_epoch,
            launch_attempt: instance.state.disk_attempt,
        }
    }

    /// Finishes a saved stop before reporting termination or allowing cleanup to release devices.
    async fn finish_stop(
        &self,
        instance: &mut Instance,
        process: Option<OwnedProcess>,
    ) -> RuntimeResult<()> {
        if let Some(process) = process {
            if instance.state.guest_pid != 0 {
                self.checkpoint_logs_before_stop(instance).await;
            }

            process.terminate().await.map_err(failure)?;
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            while !process::members(&instance.paths.cgroup)
                .map_err(failure)?
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            Ok::<_, RuntimeError>(())
        })
        .await
        .map_err(|_| RuntimeError::Timeout)??;

        self.inner
            .guests
            .request(self.endpoint(instance), Operation::Disconnect)
            .await?;
        instance.configuration = None;
        instance.record.process = None;
        instance.guest_unreachable_since = None;

        // No more device writes can arrive after process termination.
        // On failure keep the old save and let removal release the writer.
        if instance.state.guest_pid != 0
            && let Err(error) = self.flush_launch_volumes(instance).await
        {
            instance.state.exit_code = None;
            instance.state.error = error.to_string();
            return self.save(instance, Stage::Stopped);
        }

        if instance.state.stage == Stage::Flushed {
            // A run with only replicated storage has finished flushing.
            // A missing writable lease can also mean a restart interrupted
            // a session save, so let retain_application verify that case.
            if instance
                .image
                .as_ref()
                .is_some_and(|image| image.session_disk.is_none())
            {
                return self.save(instance, Stage::Stopped);
            }

            let lease = instance.state.application_lease;
            let owner = Self::disk_owner(instance);
            match self.inner.images.retain_application(lease, owner).await {
                Ok(()) => instance.state.error.clear(),
                Err(error) => {
                    instance.state.exit_code = None;
                    instance.state.error = format!("could not retain session disk: {error}");
                }
            }
        }

        self.save(instance, Stage::Stopped)
    }

    /// Removes the jail and releases any disk that still belongs to this VM.
    async fn remove(&self, instance: &mut Instance, force: bool) -> RuntimeResult<()> {
        self.discover_interrupted_spawn(instance).await?;
        let alive = self.owned_process(instance).map_err(failure)?.is_some();

        if alive && !force && instance.state.exit_code.is_none() {
            return Err(failure("running microVM cannot be removed without force"));
        }

        if alive || !matches!(instance.state.stage, Stage::Stopped | Stage::Removing) {
            self.stop(instance, Some(Duration::ZERO)).await?;
        }
        self.save(instance, Stage::Removing)?;
        self.cleanup_boot(instance)
            .await
            .map_err(super::restart::cleanup_pending)?;
        self.inner
            .images
            .release_application(instance.state.application_lease)
            .await
            .map_err(failure)?;
        self.inner
            .store
            .remove(instance.record.launch_id)
            .map_err(failure)?;
        instance.removed = true;
        instance.image = None;
        instance.boot = None;

        let mut catalog = self.inner.catalog.write();
        catalog.instances.remove(&instance.record.runtime.handle);
        catalog.names.remove(&instance.state.name);
        catalog
            .owners
            .remove(&(instance.record.workload_id, instance.record.task_epoch));
        for slot in &instance.record.slot_ids {
            catalog.slots.remove(slot);
        }
        for id in &instance.record.gpu_device_ids {
            catalog.gpus.remove(id);
        }

        let range = self.inner.config.uid_start
            ..self.inner.config.uid_start + self.inner.config.max_instances;

        if range.contains(&instance.state.uid) {
            catalog.free_uids.insert(instance.state.uid);
        }

        if (3..3 + self.inner.config.max_instances).contains(&instance.state.cid) {
            catalog.free_cids.insert(instance.state.cid);
        }

        Ok(())
    }

    /// Resolves the spawn-to-record crash window only from the recorded cgroup.
    /// The jailer may still be dropping privileges, so recovery waits for that bounded transition.
    async fn discover_interrupted_spawn(&self, instance: &mut Instance) -> RuntimeResult<()> {
        if instance.state.stage != Stage::Preparing || instance.record.process.is_some() {
            return Ok(());
        }

        if instance.state.host_boot_id != self.inner.host_boot_id {
            if !process::members(&instance.paths.cgroup)
                .map_err(failure)?
                .is_empty()
            {
                return Err(failure(
                    "a previous host boot cannot own the current cgroup processes",
                ));
            }

            return Ok(());
        }

        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(self.inner.config.startup_timeout_secs);
        let discovered = loop {
            match OwnedProcess::discover(
                self.inner.host_boot_id,
                instance.state.uid,
                &instance.paths.root,
                &instance.paths.cgroup,
            ) {
                Ok(process) => break process,
                Err(error) if tokio::time::Instant::now() >= deadline => {
                    return Err(failure(error));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        };

        if let Some((identity, _process)) = discovered {
            let digest = mantissa_guest::artifact::sha256(&instance.paths.root.join("firecracker"))
                .map_err(failure)?;

            if digest != instance.state.executable_digest {
                return Err(failure(
                    "interrupted VMM executable does not match its saved owner",
                ));
            }

            instance.record.process = Some(identity);
            self.save(instance, Stage::Preparing)?;
        }

        Ok(())
    }

    /// Rebuilds the complete identity catalog before reconnecting or cleaning any VM.
    pub(super) async fn restore(&self, records: Vec<RuntimeInstanceRecord>) -> Result<()> {
        let mut instances = Vec::new();
        let mut used_uids = BTreeSet::new();
        let mut used_cids = BTreeSet::new();
        let mut owned_disks = BTreeSet::new();

        for record in records {
            let state = State::decode(&record.backend_state)?;
            let handle = Uuid::parse_str(&record.runtime.handle)?;
            ensure!(
                handle == record.launch_id,
                "microVM handle does not match its launch identity"
            );
            let paths = Paths::new(
                &self.inner.config,
                self.inner.node_id,
                handle,
                record.boot_generation,
            )?;
            ensure!(
                record.owned_paths == paths.owned_paths(),
                "microVM owned paths do not match their configured root"
            );
            let storage = self
                .inner
                .images
                .reserve_runtime_storage(record.reserved_storage_bytes, true)
                .await?;
            let recovered_boot = (state.stage != Stage::Created)
                .then(|| self.inner.images.hold_boot(&state.boot_reference))
                .transpose()?;
            let instance = Instance {
                record,
                state,
                paths,
                image: None,
                boot: None,
                recovered_boot,
                configuration: None,
                deadline: StartupDeadline::after(Duration::ZERO),
                guest_unreachable_since: None,
                volume_requests: Vec::new(),
                tap_provisioning: Arc::new(Mutex::new(TapProvisioning::Repair)),
                tap_firewalls: Arc::clone(&self.inner.tap_firewalls),
                removed: false,
                _storage: storage,
            };
            let mut catalog = self.inner.catalog.write();
            ensure!(
                !catalog.names.contains_key(&instance.state.name),
                "duplicate recovered microVM name"
            );
            ensure!(
                used_uids.insert(instance.state.uid) && used_cids.insert(instance.state.cid),
                "duplicate recovered microVM host identity"
            );
            catalog.free_uids.remove(&instance.state.uid);
            catalog.free_cids.remove(&instance.state.cid);
            for slot in &instance.record.slot_ids {
                ensure!(
                    catalog
                        .slots
                        .insert(*slot, instance.record.workload_id)
                        .is_none(),
                    "duplicate recovered microVM scheduler slot"
                );
            }

            for id in &instance.record.gpu_device_ids {
                vfio::pci_address(id)?;
                ensure!(
                    catalog
                        .gpus
                        .insert(id.clone(), instance.record.workload_id)
                        .is_none(),
                    "duplicate recovered microVM GPU"
                );
            }

            ensure!(
                catalog
                    .owners
                    .insert((instance.record.workload_id, instance.record.task_epoch))
                    && owned_disks.insert(instance.state.application_lease),
                "duplicate recovered microVM disk ownership"
            );
            catalog.names.insert(
                instance.state.name.clone(),
                instance.record.runtime.handle.clone(),
            );
            let handle = instance.record.runtime.handle.clone();
            let instance = Arc::new(Mutex::new(instance));
            catalog.instances.insert(handle, instance.clone());
            instances.push(instance);
        }

        self.inner
            .images
            .release_orphaned_applications(&owned_disks)
            .await?;
        self.inner.images.cleanup_rejected_boots().await?;
        let mut firewall_owners = std::collections::HashSet::new();
        for instance in instances {
            let mut instance = instance.lock().await;

            if let Err(error) = self.recover(&mut instance).await {
                tracing::error!(target: "task", handle = %instance.record.runtime.handle, "microVM recovery requires attention: {error}");
                instance.state.error = error.to_string().chars().take(1024).collect();
                let stage = if matches!(
                    error.downcast_ref::<RuntimeError>(),
                    Some(RuntimeError::CleanupPending(_))
                ) || (instance.state.stage == Stage::Preparing
                    && instance.record.process.is_none())
                {
                    instance.state.stage
                } else {
                    Stage::Conflict
                };
                self.save(&mut instance, stage)?;
            }

            let stopped =
                instance.state.stage == Stage::Stopped && instance.record.process.is_none();
            if instance.removed || stopped {
                continue;
            }

            let launch = instance.record.launch_id;
            for network in &instance.state.networks {
                firewall_owners.insert((network.config.attachment_id, launch));
            }
        }

        self.inner
            .tap_firewalls
            .restore(&firewall_owners)
            .await
            .context("recover TAP firewall ownership")?;

        Ok(())
    }

    /// Adopts matching live processes independently of whether their bundle can boot again.
    async fn recover(&self, instance: &mut Instance) -> Result<()> {
        if instance.state.startup_failed {
            return self
                .remove(instance, true)
                .await
                .map_err(super::restart::cleanup_pending)
                .map_err(Into::into);
        }

        self.discover_interrupted_spawn(instance).await?;
        let process = self.owned_process(instance)?;

        if process.is_some() {
            let digest =
                mantissa_guest::artifact::sha256(&instance.paths.root.join("firecracker"))?;
            ensure!(
                digest == instance.state.executable_digest,
                "recovered VMM executable has changed"
            );
        }

        instance.image = self
            .inner
            .images
            .application_lease(instance.state.application_lease, Self::disk_owner(instance))
            .await
            .ok()
            .map(Arc::new);

        match instance.state.stage {
            Stage::Starting | Stage::Running if process.is_some() => {
                ensure!(
                    instance.image.is_some(),
                    "surviving VMM application disk lease is missing"
                );
                let boot = self.inner.images.prepare_boot(
                    &instance.state.boot_reference,
                    &instance.state.boot_manifest,
                );
                match tokio::time::timeout(Duration::from_secs(5), boot).await {
                    Ok(Ok(boot)) => {
                        ensure!(
                            boot.files.configuration.programs.build == instance.state.guest_build,
                            "recovered guest build does not match its boot artifact"
                        );
                        instance.boot = Some(boot);
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(target: "task", handle = %instance.record.runtime.handle, %error, "boot bundle is unavailable for a surviving microVM");
                    }
                    Err(_) => {
                        tracing::warn!(target: "task", handle = %instance.record.runtime.handle, "timed out checking the boot bundle for a surviving microVM");
                    }
                }

                // A temporary connection error leaves the live VM recoverable by the next
                // inspection. Host identity errors above remain isolated as conflicts.
                if let Err(error) = self.refresh(instance).await {
                    instance.state.error = error.to_string().chars().take(1024).collect();
                    self.save(instance, instance.state.stage)?;
                } else if instance.state.stage == Stage::Configured {
                    self.replace_boot(instance, instance.state.clone()).await?;
                }
            }
            Stage::Preparing
            | Stage::Prepared
            | Stage::Booting
            | Stage::Configuring
            | Stage::Configured => {
                // Only the application start operation can cross Configured.
                // A new boot can safely accept fresh configuration for this attempt.
                self.replace_boot(instance, instance.state.clone()).await?;
            }
            Stage::Removing => self.remove(instance, true).await?,
            Stage::Created | Stage::Stopped | Stage::Conflict => {}
            Stage::AwaitingFlush | Stage::Flushed => self
                .stop(instance, None)
                .await
                .map_err(super::restart::cleanup_pending)?,
            Stage::Starting | Stage::Running | Stage::Stopping => {
                if instance.state.exit_code.is_none() && instance.state.error.is_empty() {
                    instance.state.error =
                        "VMM exited without a confirmed application result".into();
                }

                self.stop(instance, Some(Duration::ZERO))
                    .await
                    .map_err(super::restart::cleanup_pending)?;
            }
        }

        if instance.state.stage == Stage::Stopped && !instance.state.volumes.is_empty() {
            // Release the old writer before a workload can claim it again.
            self.cleanup_boot(instance)
                .await
                .map_err(super::restart::cleanup_pending)?;
        }

        Ok(())
    }
}
