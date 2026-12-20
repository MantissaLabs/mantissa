use std::fs::File;

use anyhow::{Context, Result, ensure};
use mantissa_guest::model::{ApplicationDisk, Configuration, Limits};

use super::reservation::{InstanceCreation, InstanceReservation};
use super::restart::BootConfiguration;
use super::*;

impl FirecrackerRuntimeBackend {
    /// Validates launch ownership and saves it before allocating any jail resources.
    pub(super) async fn create(&self, request: RuntimeCreateRequest) -> Result<String> {
        let tools = self.tools()?;
        ensure!(
            self.inner.ready.load(Ordering::Acquire),
            "Firecracker image delivery or KVM is unavailable"
        );
        let deadline = request
            .startup_deadline
            .limit(Duration::from_secs(self.inner.config.startup_timeout_secs));
        deadline.check("preparing the runtime instance")?;
        validate_request(&request)?;

        let gpu_ids = request.gpu_device_ids.as_deref().unwrap_or_default();
        vfio::validate(gpu_ids, &self.inner.gpu_addresses)?;

        let requested_boot = request
            .boot
            .as_ref()
            .context("verified microVM boot files are missing")?;
        if request
            .required_features
            .iter()
            .any(|flag| flag == mantissa_sandbox_policy::SANDBOX_SESSION)
        {
            ensure!(
                requested_boot.files.configuration.programs.sandbox_session,
                "selected guest lacks standalone sandbox support"
            );
        }

        ensure!(
            request.sandbox_policy.is_none()
                || self
                    .inner
                    .sandbox_for(!gpu_ids.is_empty())
                    .allows_sandbox_for_guest_build(&requested_boot.files.manifest_digest),
            "boot bundle cannot enforce the requested sandbox policy"
        );
        ensure!(
            request.block_volumes.is_empty() || self.inner.volumes.is_some(),
            "replicated-volume runtime is unavailable"
        );

        let launch = request
            .launch
            .as_ref()
            .context("microVM launch identity is missing")?;
        if let Some(session) = &request.session_disk {
            ensure!(
                !launch.workload_id.is_nil()
                    && !session.session_id.is_nil()
                    && session.session_id != launch.workload_id,
                "session and run need distinct identities"
            );
            ensure!(
                session.restore_run_id.is_none_or(|id| !id.is_nil()
                    && id != launch.workload_id
                    && id != session.session_id),
                "invalid session restore run"
            );
            ensure!(
                launch.previous_attempt.is_none(),
                "session runs cannot restart a previous attempt"
            );
            ensure!(
                session
                    .volumes
                    .iter()
                    .copied()
                    .eq(request.block_volumes.iter().map(|volume| volume.key)),
                "session disk volume generations differ from the requested drives"
            );
        }

        let resources = request
            .reservation
            .context("microVM resource reservation is missing")?;
        ensure!(
            resources
                == self.inner.config.overhead.reserve_workload(
                    resources.application_cpu_millis,
                    resources.application_memory_bytes,
                    true,
                    !gpu_ids.is_empty(),
                )?,
            "microVM reservation does not match the admitted runtime allowance"
        );
        ensure!(
            resources.application_memory_bytes > 0,
            "microVM application memory must be bounded"
        );
        ensure!(
            request.resource_limits
                == ResourceLimits::from_requests(
                    resources.application_cpu_millis,
                    resources.application_memory_bytes,
                ),
            "application limits differ from the admitted resource reservation"
        );

        let RuntimeImage::Prepared(image) = &request.image else {
            anyhow::bail!("microVM requires a prepared application disk");
        };
        let base = deadline
            .run(
                "preparing the runtime instance",
                self.inner.images.application_base(image),
            )
            .await??;
        let owner = crate::images::ImageOwner {
            workload_id: launch.workload_id,
            task_epoch: launch.task_epoch,
            launch_attempt: launch.attempt,
        };

        let boot = deadline
            .run(
                "preparing runtime boot files",
                self.inner.images.prepare_boot(
                    &requested_boot.reference,
                    &requested_boot.files.manifest_digest,
                ),
            )
            .await??;
        ensure!(
            boot.files.configuration.programs.architecture == base.architecture
                && base.architecture == std::env::consts::ARCH,
            "application and boot files do not match the host architecture"
        );
        ensure!(
            boot.files.configuration.nvidia_driver.is_some() == !gpu_ids.is_empty(),
            "Firecracker GPU assignment does not match the signed guest driver"
        );

        // A saved workload may still reference a guest accepted before
        // this worker checked sandboxed GPU access at submission.
        if !gpu_ids.is_empty() && request.sandbox_policy.is_some() {
            boot.files.configuration.require_gpu_sandbox()?;
        }

        let mut configuration = guest_configuration(&base, &request, resources)?;
        let egress = self
            .egress_for(request.networks.iter().map(|network| network.network_id))
            .cloned();

        if let Some(policy) = &egress {
            configure_default_route(&mut configuration, &request.networks, policy)?;
        }

        configuration.validate()?;

        let reservation = loop {
            deadline.check("claiming a microVM identity")?;
            let creation = InstanceReservation::claim(
                &self.inner.catalog,
                &request.name,
                owner,
                &launch.slot_ids,
                gpu_ids,
            )?;
            match creation {
                InstanceCreation::Reserved(reservation) => break reservation,
                InstanceCreation::Pending(mut completion) => {
                    // The first caller closes this channel after publishing or releasing the name.
                    let _ = deadline
                        .run("waiting for the same microVM", completion.changed())
                        .await?;
                }
                InstanceCreation::Existing(instance) => {
                    let mut instance = deadline
                        .run("waiting for the previous boot", instance.lock())
                        .await?;
                    ensure!(
                        !instance.removed
                            && instance.record.workload_id == owner.workload_id
                            && instance.record.task_epoch == owner.task_epoch,
                        "microVM name belongs to another workload assignment"
                    );

                    return Box::pin(self.reuse_instance(
                        &mut instance,
                        request,
                        BootConfiguration {
                            configuration,
                            boot,
                            egress,
                            deadline,
                        },
                    ))
                    .await;
                }
            }
        };

        let uid = reservation.uid;
        let cid = reservation.cid;
        ensure!(
            nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))?.is_none()
                && nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(uid))?.is_none(),
            "microVM host identity is assigned to a host account"
        );

        let handle = Uuid::new_v4();
        let paths = Paths::new(&self.inner.config, self.inner.node_id, handle, 1)?;

        // The jailer copies its executable for each VM. Shared boot files and the private
        // application disk retain their own image-service reservations.
        let bytes = tools
            .bytes
            .checked_add(64 * 1024)
            .context("jail storage charge overflow")?;
        let storage = deadline
            .run(
                "reserving runtime storage",
                self.inner.images.reserve_runtime_storage(bytes, false),
            )
            .await??;
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        let image = Arc::new(
            deadline
                .run(
                    "preparing the private application disk",
                    self.inner
                        .images
                        .private_application(owner, &base, request.session_disk),
                )
                .await??,
        );
        let lease_id = image
            .lease_id
            .context("private application lease is missing")?;
        let serial =
            File::open(&image.disk_path).and_then(|file| mantissa_guest::drive_serial(&file));

        match serial {
            Ok(serial) => configuration.application.serial = serial,
            Err(error) => {
                self.inner.images.release_application(lease_id).await?;
                return Err(error).context("read private application disk identity");
            }
        }

        if let Err(error) = deadline.check("preparing the private application disk") {
            self.inner.images.release_application(lease_id).await?;
            return Err(error.into());
        }

        let state = State {
            stage: Stage::Created,
            name: request.name.clone(),
            labels: request.labels.unwrap_or_default(),
            uid,
            cid,
            application_lease: lease_id,
            boot_reference: boot.reference.clone(),
            boot_manifest: boot.files.manifest_digest.clone(),
            executable_digest: tools.digest.clone(),
            created,
            guest_pid: 0,
            exit_code: None,
            error: String::new(),
            attempt: launch.attempt,
            disk_attempt: launch.attempt,
            awaiting_start: true,
            startup_failed: false,
            tty: request.tty,
            guest_build: boot.files.configuration.programs.build.clone(),
            image_digest: image.manifest_digest.clone(),
            host_boot_id: self.inner.host_boot_id,
            volumes: request
                .block_volumes
                .iter()
                .map(|volume| volume.key)
                .collect(),
            egress,
            networks: request
                .networks
                .into_iter()
                .map(|config| state::Network {
                    config,
                    link_index: 0,
                })
                .collect(),
        };
        let record = RuntimeInstanceRecord {
            workload_id: launch.workload_id,
            task_epoch: launch.task_epoch,
            launch_id: handle,
            runtime: RuntimeInstanceRef::new("firecracker", handle.to_string()),
            boot_generation: 1,
            process: None,
            owned_paths: paths.owned_paths(),
            attachments: Vec::new(),
            slot_ids: launch.slot_ids.clone(),
            gpu_device_ids: gpu_ids.to_vec(),
            resources,
            reserved_storage_bytes: bytes,
            backend_state: state.encode(),
        };
        let saved = self.inner.store.put(&record);
        let instance = Instance {
            record,
            state,
            paths,
            image: Some(image),
            boot: Some(boot),
            recovered_boot: None,
            configuration: Some(configuration),
            deadline,
            guest_unreachable_since: None,
            volume_requests: request.block_volumes,
            tap_provisioning: Arc::new(Mutex::new(TapProvisioning::Create)),
            tap_firewalls: Arc::clone(&self.inner.tap_firewalls),
            removed: false,
            _storage: storage,
        };

        // Even an uncertain database write retains its disk and identity in inventory.
        // Cleanup can retry without leaving a private copy owned by no controller.
        reservation.publish(instance);
        saved?;

        Ok(handle.to_string())
    }
}

/// Uses the selected overlay's reserved resolver address as the guest gateway.
/// The attachment provisioner enables forwarding only for the permitted destinations.
fn configure_default_route(
    configuration: &mut Configuration,
    networks: &[RuntimeNetworkConfig],
    policy: &MicrovmEgressConfig,
) -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let network = networks
        .iter()
        .find(|network| network.network_id == policy.network_id)
        .context("microVM egress network is missing from the launch")?;

    for destination in &policy.destinations {
        let destination = crate::network::allocator::parse_overlay_cidr(destination)?;
        ensure!(
            destination.base_ip.is_ipv4() == network.address.is_ipv4(),
            "microVM egress destinations must match the selected network's address family"
        );
    }

    let destination = if network.address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    configuration.routes.push(mantissa_guest::model::Route {
        mac: guest_mac(&network.mac)?,
        destination,
        prefix: 0,
        gateway: Some(network.resolver),
    });

    Ok(())
}

/// Rejects unsupported features before creating a record, cgroup, or VM process.
fn validate_request(request: &RuntimeCreateRequest) -> Result<()> {
    let (profile, sandboxed) = match request.isolation_mode {
        IsolationMode::Standard => ("firecracker", false),
        IsolationMode::Sandboxed => ("firecracker-nono", true),
    };
    ensure!(
        request.execution_platform == ExecutionPlatform::MicroVm
            && request
                .isolation_profile
                .as_deref()
                .is_none_or(|value| value == profile)
            && request.sandbox_policy.is_some() == sandboxed,
        "Firecracker execution contract does not match the requested sandbox policy"
    );
    ensure!(
        request.required_features.iter().all(|feature| matches!(
            feature.as_str(),
            NETWORK_ATTACHMENTS
                | GPU
                | SECRET_FILES
                | VOLUME_MOUNTS
                | SANDBOX_POLICY
                | mantissa_sandbox_policy::SANDBOX_SESSION
                | "exec"
                | "interactive_exec"
                | "logs"
                | "attach"
                | "tty"
        )) && request.ports.is_empty()
            && request.attachments.is_empty(),
        "Firecracker launch requests an unimplemented feature"
    );

    let gpus = request.gpu_device_ids.as_deref().unwrap_or_default();
    ensure!(
        request
            .required_features
            .iter()
            .any(|feature| feature == GPU)
            == !gpus.is_empty(),
        "Firecracker GPU bindings must match the admitted GPU feature"
    );

    if !gpus.is_empty() {
        // PCI mode also moves the application drive, vsock and other virtio devices
        // onto the root bus, which has 31 assignable slots on both architectures.
        let devices = 2 + request.networks.len() + request.block_volumes.len() + gpus.len();
        ensure!(devices <= 31, "Firecracker PCI device limit exceeded");
    }

    ensure!(
        request.networks.is_empty()
            || request
                .sandbox_policy
                .as_ref()
                .is_none_or(|policy| policy.network != RuntimeSandboxNetworkMode::Blocked),
        "network-blocked microVMs cannot attach host networks"
    );
    ensure!(
        request.networks.is_empty() || crate::network::attachment::tap_available(),
        "microVM networking requires TAP provisioning and the BPF guard"
    );

    ensure!(
        !request.name.is_empty()
            && request.name.len() <= 255
            && !request.name.contains('\0')
            && Uuid::parse_str(&request.name).is_err(),
        "invalid microVM name"
    );
    let labels = request.labels.as_ref();
    ensure!(
        labels.is_none_or(|labels| labels.len() <= 64
            && labels.iter().all(|(key, value)| {
                key.len() <= 255
                    && value.len() <= 512
                    && !key.contains('\0')
                    && !value.contains('\0')
            })),
        "microVM ownership labels exceed their limits"
    );
    let launch = request
        .launch
        .as_ref()
        .context("microVM launch identity is missing")?;
    ensure!(
        !launch.workload_id.is_nil() && !launch.slot_ids.is_empty(),
        "invalid microVM workload ownership"
    );
    let distinct = launch
        .slot_ids
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    ensure!(
        distinct.len() == launch.slot_ids.len(),
        "microVM scheduler slots contain duplicate identities"
    );

    validate_networks(launch.workload_id, &request.networks)?;
    let mut volumes = BTreeSet::new();
    ensure!(
        request.block_volumes.len() <= 32
            && request
                .block_volumes
                .iter()
                .all(|volume| volumes.insert(volume.key)),
        "microVM volume requests must have distinct generations and fit the drive limit"
    );

    Ok(())
}

/// Checks the reserved network identities and rejects ambiguous connected routes before launch.
fn validate_networks(workload_id: Uuid, networks: &[RuntimeNetworkConfig]) -> Result<()> {
    ensure!(
        networks.len() <= 8,
        "microVM supports up to eight network attachments"
    );
    let mut ids = BTreeSet::new();
    let mut macs = BTreeSet::new();

    for (index, network) in networks.iter().enumerate() {
        let attachment =
            crate::network::types::compute_network_attachment_id(workload_id, network.network_id);
        ensure!(
            network.attachment_id == attachment
                && network.host_interface == crate::network::naming::host_iface_name(attachment)
                && ids.insert(network.network_id)
                && macs.insert(guest_mac(&network.mac)?),
            "microVM network attachment identity is invalid or repeated"
        );
        ensure!(
            network.prefix != 0
                && !network.address.is_unspecified()
                && !network.address.is_multicast()
                && network.address != network.resolver
                && same_prefix(network.address, network.resolver, network.prefix),
            "microVM network resolver must be on the attached subnet"
        );

        for other in &networks[..index] {
            ensure!(
                !same_prefix(
                    network.address,
                    other.address,
                    network.prefix.min(other.prefix)
                ),
                "microVM attached subnets overlap"
            );
        }
    }

    Ok(())
}

/// Compares the common network bits without combining IPv4 and IPv6 routes.
fn same_prefix(first: std::net::IpAddr, second: std::net::IpAddr, prefix: u8) -> bool {
    use std::net::IpAddr;

    match (first, second) {
        (IpAddr::V4(first), IpAddr::V4(second)) if (1..=32).contains(&prefix) => {
            (u32::from(first) ^ u32::from(second)) >> (32 - prefix) == 0
        }
        (IpAddr::V6(first), IpAddr::V6(second)) if (1..=128).contains(&prefix) => {
            (u128::from(first) ^ u128::from(second)) >> (128 - prefix) == 0
        }
        _ => false,
    }
}

/// Uses the same MAC bytes for the Firecracker NIC and the guest supervisor.
fn guest_mac(mac: &str) -> Result<[u8; 6]> {
    let bytes = mac
        .split(':')
        .map(|part| u8::from_str_radix(part, 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;

    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("microVM network MAC must have six bytes"))
}

/// Combines verified image defaults with this launch's overrides without saving plaintext to disk.
fn guest_configuration(
    image: &PreparedImage,
    request: &RuntimeCreateRequest,
    resources: crate::runtime::resources::RuntimeReservation,
) -> Result<Configuration> {
    let process = &image.process;
    let command = if request
        .required_features
        .iter()
        .any(|flag| flag == mantissa_sandbox_policy::SANDBOX_SESSION)
    {
        request.command.clone().context("missing sandbox command")?
    } else {
        process.arguments(request.command.as_deref().unwrap_or_default())?
    };

    // A sandboxed agent can select a workspace different from the image default.
    // The guest validates that the process and sandbox use the same directory.
    let directory = match request
        .sandbox_policy
        .as_ref()
        .and_then(|policy| policy.working_directory.as_deref())
    {
        Some(path) => path
            .to_str()
            .context("sandbox working directory must be UTF-8")?
            .to_owned(),
        None => process.working_directory.clone(),
    };

    let mut environment = process
        .environment(
            request
                .env_vars
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )?
        .into_iter()
        .map(|value| {
            let (name, value) = value
                .split_once('=')
                .context("invalid application environment")?;
            Ok((name.to_owned(), value.to_owned()))
        })
        .collect::<Result<Vec<_>>>()?;

    // An image may set environment defaults. Only the verified restore source
    // can tell a session entrypoint which run's files it is opening.
    if let Some(session) = &request.session_disk {
        const RESTORED_FROM: &str = "MANTISSA_AGENT_RESTORED_FROM_RUN";
        environment.retain(|(name, _)| name != RESTORED_FROM);
        if let Some(run) = session.restore_run_id {
            environment.push((RESTORED_FROM.into(), run.to_string()));
        }
    }

    let file = File::open(&image.disk_path)?;
    let networks = request
        .networks
        .iter()
        .map(|network| {
            Ok(mantissa_guest::model::Network {
                mac: guest_mac(&network.mac)?,
                address: network.address,
                prefix: network.prefix,
                mtu: network.mtu,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let dns_servers = request
        .networks
        .iter()
        .map(|network| network.resolver)
        .collect();
    let secrets = request
        .secret_files
        .iter()
        .flat_map(|files| files.entries.iter())
        .map(|file| {
            let target = file
                .target
                .to_str()
                .context("guest secret target must be UTF-8")?;

            Ok(mantissa_guest::model::SecretFile {
                target: target.into(),
                bytes: file.bytes.clone(),
                mode: file.mode,
                uid: file.uid,
                gid: file.gid,
            })
        })
        .collect::<Result<_>>()?;

    Ok(Configuration {
        command,
        environment,
        directory,
        uid: process.uid,
        gid: process.gid,
        groups: process.supplementary_gids.clone(),
        stop_signal: process.stop_signal,
        application: ApplicationDisk {
            drive_id: mantissa_guest::model::APPLICATION_DRIVE_ID.into(),
            serial: mantissa_guest::drive_serial(&file)?,
            filesystem_uuid: image.filesystem_uuid.clone(),
        },
        limits: Limits {
            cpu_millis: resources.application_cpu_millis,
            memory_bytes: resources.application_memory_bytes,
            processes: 128,
        },
        networks,
        dns_servers,
        mounts: Vec::new(),
        routes: Vec::new(),
        secrets,
        sandbox: request.sandbox_policy.clone(),
        gpu_count: request
            .gpu_device_ids
            .as_ref()
            .map_or(0, |ids| ids.len() as u32),
        open_stdin: request.open_stdin,
        tty: request.tty,
    })
}
