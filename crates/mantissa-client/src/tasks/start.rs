use crate::config::ClientConfig;
use crate::connection;
use crate::gpu::GpuRequest;
use crate::runtime_contract::{
    DEFAULT_EXECUTION_PLATFORM, normalize_execution_platform, normalize_isolation_mode,
    normalize_isolation_profile,
};
use crate::tasks::{RuntimeSandboxPolicy, TaskRow};
use crate::volumes;
use anyhow::{Result, ensure};

pub struct TaskStartOptions<'a> {
    pub name: &'a str,
    pub image: &'a str,
    pub execution_platform: Option<&'a str>,
    pub isolation_mode: Option<&'a str>,
    pub isolation_profile: Option<&'a str>,
    pub sandbox_policy: Option<&'a RuntimeSandboxPolicy>,
    pub registry_auth: Option<crate::jobs::manifest::SecretReference>,
    pub command: &'a [String],
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub gpu: GpuRequest,
    pub volumes: &'a [String],
}

/// Starts one standalone task and returns its created task snapshot.
pub async fn start(cfg: &ClientConfig, options: &TaskStartOptions<'_>) -> Result<TaskRow> {
    let platform = normalize_execution_platform(
        options
            .execution_platform
            .unwrap_or(DEFAULT_EXECUTION_PLATFORM),
    )?;
    let isolation = normalize_isolation_mode(options.isolation_mode.unwrap_or("standard"))?;
    let profile = normalize_isolation_profile(options.isolation_profile);
    ensure!(
        isolation != "sandboxed" || options.sandbox_policy.is_some(),
        "sandboxed isolation requires a sandbox policy"
    );
    ensure!(
        isolation == "sandboxed" || options.sandbox_policy.is_none(),
        "a sandbox policy requires sandboxed isolation"
    );

    if let Some(auth) = &options.registry_auth
        && auth.name.trim().is_empty()
    {
        anyhow::bail!("registry_auth secret name must not be empty");
    }

    let resolved_volumes = volumes::resolve_cli_volume_mounts(cfg, options.volumes).await?;
    let client = connection::get_local_session(cfg).await?;

    let request = client.get_task_request();
    let task = request.send().pipeline.get_task();
    let mut request = task.start_request();

    {
        let mut builder = request.get().init_request();
        builder.set_name(options.name);
        builder.set_image(options.image);
        builder.set_execution_platform(&platform);
        builder.set_isolation_mode(&isolation);
        if let Some(profile) = &profile {
            builder.set_isolation_profile(profile);
        }
        if let Some(policy) = options.sandbox_policy {
            mantissa_sandbox_policy::wire::write_policy(
                policy,
                builder.reborrow().init_sandbox_policy(),
            );
        }

        if let Some(auth) = &options.registry_auth {
            crate::workload_wire::write_secret_reference(
                builder.reborrow().init_registry_auth(),
                auth,
            );
        }

        let mut cmd_builder = builder
            .reborrow()
            .init_command(options.command.len() as u32);
        for (idx, arg) in options.command.iter().enumerate() {
            cmd_builder.set(idx as u32, arg);
        }
        builder.set_cpu_millis(options.cpu_millis);
        builder.set_memory_bytes(options.memory_bytes);
        options.gpu.write(|| builder.reborrow().init_gpu());
        builder.reborrow().init_slot_ids(0);
        builder.reborrow().init_gpu_device_ids(0);
        let mut volume_builder = builder
            .reborrow()
            .init_volumes(resolved_volumes.len() as u32);
        for (idx, mount) in resolved_volumes.iter().enumerate() {
            let mut entry = volume_builder.reborrow().get(idx as u32);
            entry.set_volume_id(mount.volume_id.as_bytes());
            entry.set_volume_name(&mount.volume_name);
            entry.set_target(&mount.target);
            entry.set_read_only(mount.read_only);
        }
    }

    let response = request.send().promise.await?;
    let spec = response.get()?.get_spec()?;
    Ok(TaskRow::from_reader(spec)?)
}
