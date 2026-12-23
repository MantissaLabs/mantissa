use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender};

use crate::runtime::registry_auth::RegistryAuth;
use crate::runtime::types::{
    RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities, RuntimeCreateRequest,
    RuntimeError, RuntimeExecInput, RuntimeExecOptions, RuntimeExecResult, RuntimeInfo,
    RuntimeListScope, RuntimeLogFrame, RuntimeLogsOptions, RuntimeNetworkConfig, RuntimeResult,
    RuntimeStateInfo, RuntimeSupportProfile, RuntimeUsageSample,
};
use crate::workload::model::ExecutionPlatform;

/// Canonical backend kind name used when explicitly selecting the in-memory runtime.
pub const IN_MEMORY_RUNTIME_BACKEND_KIND: &str = "in-memory";

/// Returns whether tests requested the shared in-memory runtime backend through one env override.
pub fn use_in_memory_runtime_backend_from_env() -> bool {
    std::env::var_os("MANTISSA_TEST_INMEMORY_CONTAINER_MANAGER").is_some()
}

#[derive(Default)]
pub struct InMemoryRuntimeBackend {
    attachment_pid: Option<i32>,
    instances: AsyncMutex<HashMap<String, InMemoryRuntimeEntry>>,
    names: AsyncMutex<HashMap<String, String>>,
    default_usage: AsyncMutex<InMemoryRuntimeUsage>,
    #[cfg(test)]
    owned_slots: parking_lot::RwLock<std::collections::BTreeMap<u64, uuid::Uuid>>,
    #[cfg(any(test, feature = "testkit"))]
    pub(crate) vfio_gpu_addresses: Vec<String>,
    #[cfg(any(test, feature = "testkit"))]
    pub(crate) vfio_capabilities: HashMap<String, crate::gpu::GpuCapabilities>,
    #[cfg(test)]
    owned_gpus: parking_lot::RwLock<std::collections::BTreeMap<String, uuid::Uuid>>,
}

#[derive(Clone)]
struct InMemoryRuntimeEntry {
    id: String,
    name: String,
    image: String,
    labels: HashMap<String, String>,
    prepared: bool,
    running: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct InMemoryRuntimeUsage {
    cpu_usage_nanos: u64,
    memory_current_bytes: u64,
}

impl InMemoryRuntimeBackend {
    /// Advertise one isolated card so lifecycle tests use real scheduler
    /// reservations without depending on the host's NVIDIA driver.
    #[cfg(feature = "testkit")]
    pub fn with_vfio_gpu(address: &str, capabilities: crate::gpu::GpuCapabilities) -> Self {
        Self {
            vfio_gpu_addresses: vec![address.into()],
            vfio_capabilities: HashMap::from([(address.into(), capabilities)]),
            ..Default::default()
        }
    }

    /// Supply the disk identity expected by the VM launch contract without
    /// allocating host files for an in-memory instance.
    #[cfg(feature = "testkit")]
    pub(crate) fn vm_image(image: &str) -> RuntimeResult<crate::runtime::records::RuntimeImage> {
        use crate::runtime::records::{PreparedImage, RuntimeImage};
        use crate::runtime::resources::RuntimeStorageBudget;

        let base = PreparedImage::new(
            image.into(),
            std::env::consts::ARCH.into(),
            Default::default(),
            0,
            image.into(),
            RuntimeStorageBudget::new(0).reserve(0)?,
        );

        Ok(RuntimeImage::Prepared(base.into()))
    }

    /// Let a privileged networking fixture attach a real backend namespace while
    /// retaining a separate workload inventory for each simulated node.
    pub fn with_network_namespace(pid: i32) -> Self {
        Self {
            attachment_pid: Some(pid),
            ..Default::default()
        }
    }

    /// Models durable VM ownership independently of task rows when testing scheduler recovery.
    #[cfg(test)]
    pub(crate) fn set_owned_slots(&self, slots: std::collections::BTreeMap<u64, uuid::Uuid>) {
        *self.owned_slots.write() = slots;
    }

    /// Model a VM holding its GPUs until its jail has been removed.
    #[cfg(test)]
    pub(crate) fn set_owned_gpus(&self, devices: std::collections::BTreeMap<String, uuid::Uuid>) {
        *self.owned_gpus.write() = devices;
    }

    /// Builds one not-found error for the named runtime handle.
    fn not_found(runtime_id: &str) -> RuntimeError {
        RuntimeError::NotFound(runtime_id.to_string())
    }

    /// Builds one deterministic name-conflict error for repeated runtime names.
    fn name_conflict(name: &str) -> RuntimeError {
        RuntimeError::backend(Some(409), format!("runtime name '{name}' already in use"))
    }

    /// Resolves one runtime id from either the backend id or the deterministic runtime name.
    async fn resolve_runtime_id(&self, key: &str) -> Option<String> {
        {
            let instances = self.instances.lock().await;
            if instances.contains_key(key) {
                return Some(key.to_string());
            }
        }

        let names = self.names.lock().await;
        names.get(key).cloned()
    }

    /// Sets the usage sample returned for every in-memory runtime instance.
    pub async fn set_default_usage_sample(&self, cpu_usage_nanos: u64, memory_current_bytes: u64) {
        *self.default_usage.lock().await = InMemoryRuntimeUsage {
            cpu_usage_nanos,
            memory_current_bytes,
        };
    }
}

/// Creates the shared in-memory runtime backend used by tests and env-driven local runs.
pub fn new_in_memory_runtime_backend() -> Arc<dyn RuntimeBackend + Send + Sync> {
    Arc::new(InMemoryRuntimeBackend::default())
}

#[async_trait]
impl RuntimeBackend for InMemoryRuntimeBackend {
    /// Supplies explicitly retained capacity for scheduler and workload repair regressions.
    #[cfg(test)]
    fn owned_slots(&self) -> RuntimeResult<std::collections::BTreeMap<u64, uuid::Uuid>> {
        Ok(self.owned_slots.read().clone())
    }

    /// Provide the worker's verified PCI addresses without requiring VFIO hardware in tests.
    #[cfg(any(test, feature = "testkit"))]
    fn vfio_gpu_addresses(&self) -> &[String] {
        &self.vfio_gpu_addresses
    }

    /// Model the optional hardware inventory of a worker with isolated GPUs.
    #[cfg(any(test, feature = "testkit"))]
    fn vfio_gpu_capabilities(&self, address: &str) -> Option<&crate::gpu::GpuCapabilities> {
        self.vfio_capabilities.get(address)
    }

    /// Report the GPUs retained by a simulated VM during scheduler cleanup.
    #[cfg(test)]
    fn owned_gpus(&self) -> std::collections::BTreeMap<String, uuid::Uuid> {
        self.owned_gpus.read().clone()
    }

    /// Creates one synthetic in-memory runtime entry.
    async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<String> {
        {
            let names = self.names.lock().await;
            if names.contains_key(&request.name) {
                return Err(Self::name_conflict(&request.name));
            }
        }

        let id = uuid::Uuid::new_v4().to_string();
        let entry = InMemoryRuntimeEntry {
            id: id.clone(),
            name: request.name.clone(),
            image: request.image.reference().to_string(),
            labels: request.labels.unwrap_or_default(),
            prepared: false,
            running: false,
        };

        self.instances.lock().await.insert(id.clone(), entry);
        self.names.lock().await.insert(request.name, id.clone());
        Ok(id)
    }

    /// Prepares synthetic network devices without reporting the workload as running.
    async fn prepare_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let mut instances = self.instances.lock().await;
        let Some(instance) = instances.get_mut(&id) else {
            return Err(Self::not_found(runtime_id));
        };

        instance.prepared = true;

        Ok(())
    }

    /// Publishes synthetic workload execution only after runtime preparation has succeeded.
    async fn start_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
        let id = self
            .resolve_runtime_id(runtime_id)
            .await
            .ok_or_else(|| Self::not_found(runtime_id))?;
        let mut instances = self.instances.lock().await;
        let instance = instances
            .get_mut(&id)
            .ok_or_else(|| Self::not_found(runtime_id))?;

        if !instance.prepared {
            return Err(RuntimeError::OperationFailed(
                "runtime instance has not been prepared".to_string(),
            ));
        }

        instance.running = true;
        Ok(())
    }

    /// Supplies one synthetic namespace target for each network of a prepared instance.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        _network_id: uuid::Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        let id = self
            .resolve_runtime_id(runtime_id)
            .await
            .ok_or_else(|| Self::not_found(runtime_id))?;
        let instances = self.instances.lock().await;
        let instance = instances
            .get(&id)
            .ok_or_else(|| Self::not_found(runtime_id))?;

        Ok(instance
            .prepared
            .then_some(RuntimeAttachmentTarget::NetworkNamespacePid(
                self.attachment_pid.unwrap_or(1000),
            )))
    }

    /// Accepts the already validated synthetic network configuration without touching the host.
    async fn configure_instance_networks(
        &self,
        runtime_id: &str,
        _networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        self.resolve_runtime_id(runtime_id)
            .await
            .ok_or_else(|| Self::not_found(runtime_id))?;

        Ok(())
    }

    /// Marks one in-memory runtime as stopped.
    async fn stop_instance(
        &self,
        runtime_id: &str,
        _timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let mut instances = self.instances.lock().await;
        let Some(instance) = instances.get_mut(&id) else {
            return Err(Self::not_found(runtime_id));
        };

        instance.running = false;
        instance.prepared = false;

        Ok(())
    }

    /// Executes one successful synthetic command when the runtime is running.
    async fn exec_instance(
        &self,
        runtime_id: &str,
        _command: &[String],
        _timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let instances = self.instances.lock().await;
        let Some(instance) = instances.get(&id) else {
            return Err(Self::not_found(runtime_id));
        };

        if !instance.running {
            return Err(RuntimeError::OperationFailed(format!(
                "runtime {runtime_id} is not running"
            )));
        }

        Ok(RuntimeExecResult { exit_code: Some(0) })
    }

    /// Drains the interactive input stream and reports one successful synthetic exec.
    async fn exec_instance_stream(
        &self,
        runtime_id: &str,
        options: &RuntimeExecOptions,
        _output_tx: MpscSender<RuntimeLogFrame>,
        mut input_rx: MpscReceiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        if options.command.is_empty() {
            return Err(RuntimeError::OperationFailed(
                "exec command must contain at least one argument".to_string(),
            ));
        }

        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let instances = self.instances.lock().await;
        let Some(instance) = instances.get(&id) else {
            return Err(Self::not_found(runtime_id));
        };

        if !instance.running {
            return Err(RuntimeError::OperationFailed(format!(
                "runtime {runtime_id} is not running"
            )));
        }

        drop(instances);

        while input_rx.recv().await.is_some() {}

        Ok(RuntimeExecResult { exit_code: Some(0) })
    }

    /// Marks one in-memory runtime as restarted.
    async fn restart_instance(
        &self,
        runtime_id: &str,
        _timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let mut instances = self.instances.lock().await;
        let Some(instance) = instances.get_mut(&id) else {
            return Err(Self::not_found(runtime_id));
        };
        instance.prepared = true;
        instance.running = true;
        Ok(())
    }

    /// Removes one in-memory runtime and any name mapping pointing at it.
    async fn remove_instance(
        &self,
        runtime_id: &str,
        _force: bool,
        _remove_volumes: bool,
    ) -> RuntimeResult<()> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Ok(());
        };

        let removed = self.instances.lock().await.remove(&id);
        if let Some(entry) = removed {
            self.names.lock().await.remove(&entry.name);
        }
        Ok(())
    }

    /// Lists the synthetic runtime inventory tracked by the in-memory backend.
    async fn list_instances(&self, scope: RuntimeListScope) -> RuntimeResult<Vec<RuntimeInfo>> {
        let instances = self.instances.lock().await;
        let mut out = Vec::with_capacity(instances.len());
        for entry in instances.values() {
            if scope != RuntimeListScope::All && !entry.labels.contains_key("mantissa.workload_id")
            {
                continue;
            }
            out.push(RuntimeInfo {
                id: entry.id.clone(),
                name: entry.name.clone(),
                image: entry.image.clone(),
                labels: entry.labels.clone(),
                status: if entry.running {
                    "running".to_string()
                } else {
                    "stopped".to_string()
                },
                state: RuntimeStateInfo {
                    raw_status: Some(if entry.running {
                        "running".to_string()
                    } else if entry.prepared {
                        "created".to_string()
                    } else {
                        "exited".to_string()
                    }),
                    running: Some(entry.running),
                    pid: Some(if entry.prepared {
                        i64::from(self.attachment_pid.unwrap_or(1000))
                    } else {
                        0
                    }),
                    ..Default::default()
                },
                created: 0,

                ..Default::default()
            });
        }
        Ok(out)
    }

    /// Returns one inspect-level runtime snapshot for the requested in-memory entry.
    async fn inspect_instance(&self, runtime_id: &str) -> RuntimeResult<RuntimeInfo> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let instances = self.instances.lock().await;
        let Some(entry) = instances.get(&id) else {
            return Err(Self::not_found(runtime_id));
        };

        Ok(RuntimeInfo {
            id: entry.id.clone(),
            name: entry.name.clone(),
            image: entry.image.clone(),
            labels: entry.labels.clone(),
            status: if entry.running {
                "running".to_string()
            } else {
                "stopped".to_string()
            },
            state: RuntimeStateInfo {
                raw_status: Some(if entry.running {
                    "running".to_string()
                } else if entry.prepared {
                    "created".to_string()
                } else {
                    "exited".to_string()
                }),
                running: Some(entry.running),
                pid: Some(if entry.prepared {
                    i64::from(self.attachment_pid.unwrap_or(1000))
                } else {
                    0
                }),
                ..Default::default()
            },
            created: 0,

            ..Default::default()
        })
    }

    /// Returns one synthetic usage sample for the requested in-memory runtime.
    async fn sample_instance_usage(&self, runtime_id: &str) -> RuntimeResult<RuntimeUsageSample> {
        let Some(id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };

        let usage = *self.default_usage.lock().await;
        Ok(RuntimeUsageSample {
            runtime_id: id,
            boot_generation: None,
            sampled_at_unix_ms: current_unix_time_millis(),
            cpu_usage_nanos: usage.cpu_usage_nanos,
            memory_current_bytes: usage.memory_current_bytes,
            host_vmm: None,
        })
    }

    /// Reports that every image is locally available in the in-memory backend.
    async fn image_present(&self, _image: &str) -> RuntimeResult<bool> {
        Ok(true)
    }

    /// Treats image pulls as no-ops because the in-memory backend has no image store.
    async fn pull_image(
        &self,
        _image: &str,
        _registry_auth: Option<&RegistryAuth>,
    ) -> RuntimeResult<()> {
        Ok(())
    }

    /// Advertises the capabilities implemented by the shared in-memory backend.
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            exec: true,
            interactive_exec: true,
            logs: true,
            attach: false,
            lifecycle_events: false,
        }
    }

    /// Advertise the Firecracker contract for a simulated VFIO worker and
    /// the ordinary OCI contracts for other in-memory workers.
    fn advertised_support(&self) -> RuntimeSupportProfile {
        #[cfg(any(test, feature = "testkit"))]
        if !self.vfio_gpu_addresses.is_empty() {
            return RuntimeSupportProfile::from_firecracker_contracts(
                crate::config::MicrovmRuntimeConfig::default().overhead,
                self.capabilities()
                    .feature_flags()
                    .into_iter()
                    .chain(["gpu".to_owned()]),
                true,
            );
        }

        RuntimeSupportProfile::new(
            [ExecutionPlatform::Oci],
            [
                crate::workload::model::IsolationMode::Standard,
                crate::workload::model::IsolationMode::Sandboxed,
            ],
            ["default", "oci-default"],
            self.capabilities()
                .feature_flags()
                .into_iter()
                .chain(
                    crate::runtime::support::OCI_EXECUTION_FEATURES
                        .iter()
                        .map(|value| (*value).to_string()),
                )
                .chain([
                    "sandbox-policy".to_string(),
                    mantissa_sandbox_policy::SANDBOX_SESSION.to_owned(),
                ]),
        )
    }

    /// Accepts log-stream requests without emitting any synthetic frames.
    async fn stream_instance_logs(
        &self,
        runtime_id: &str,
        _options: &RuntimeLogsOptions,
        _logs_tx: MpscSender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        let Some(_id) = self.resolve_runtime_id(runtime_id).await else {
            return Err(Self::not_found(runtime_id));
        };
        Ok(())
    }
}

/// Returns the current Unix timestamp in milliseconds for synthetic usage samples.
fn current_unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Preparation must expose attachment targets while payload execution waits for final start.
    #[tokio::test]
    async fn prepared_instance_has_network_target_before_payload_starts() {
        let backend = InMemoryRuntimeBackend::default();
        let id = backend
            .create_instance(RuntimeCreateRequest {
                name: "staged".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        let network = uuid::Uuid::new_v4();

        assert!(backend.start_instance(&id).await.is_err());
        assert_eq!(
            backend
                .network_attachment_target(&id, network)
                .await
                .unwrap(),
            None
        );

        backend.prepare_instance(&id).await.unwrap();
        backend.configure_instance_networks(&id, &[]).await.unwrap();

        assert_eq!(
            backend.inspect_instance(&id).await.unwrap().state.running,
            Some(false)
        );
        assert_eq!(
            backend
                .network_attachment_target(&id, network)
                .await
                .unwrap(),
            Some(RuntimeAttachmentTarget::NetworkNamespacePid(1000))
        );

        backend.start_instance(&id).await.unwrap();
        assert_eq!(
            backend.inspect_instance(&id).await.unwrap().state.running,
            Some(true)
        );

        backend.stop_instance(&id, None).await.unwrap();
        assert_eq!(
            backend
                .network_attachment_target(&id, network)
                .await
                .unwrap(),
            None
        );
    }

    /// Workload repair must keep stopped owned instances while full inventory retains foreign users.
    #[tokio::test]
    async fn inventory_scope_keeps_stopped_workloads_and_foreign_instances_separate() {
        let backend = InMemoryRuntimeBackend::default();
        let owned = backend
            .create_instance(RuntimeCreateRequest {
                name: "owned".to_string(),
                labels: Some(HashMap::from([(
                    "mantissa.workload_id".to_string(),
                    uuid::Uuid::new_v4().to_string(),
                )])),
                ..Default::default()
            })
            .await
            .expect("create owned instance");
        let foreign = backend
            .create_instance(RuntimeCreateRequest {
                name: "foreign".to_string(),
                ..Default::default()
            })
            .await
            .expect("create foreign instance");

        let workloads = backend
            .list_instances(RuntimeListScope::Workloads)
            .await
            .expect("workload inventory");
        let all = backend
            .list_instances(RuntimeListScope::All)
            .await
            .expect("full inventory");
        assert_eq!(workloads.len(), 1);
        assert_eq!(workloads[0].id, owned);
        assert_eq!(workloads[0].state.running, Some(false));
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|instance| instance.id == foreign));
    }
}
