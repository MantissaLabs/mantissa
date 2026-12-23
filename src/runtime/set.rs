use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender};
use tracing::warn;

use crate::runtime::registry_auth::RegistryAuth;
use crate::runtime::types::{
    RuntimeAttachOptions, RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities,
    RuntimeCreateRequest, RuntimeError, RuntimeEvents, RuntimeExecInput, RuntimeExecOptions,
    RuntimeExecResult, RuntimeInfo, RuntimeInstanceRef, RuntimeListScope, RuntimeLogFrame,
    RuntimeLogsOptions, RuntimeNetworkConfig, RuntimeResult, RuntimeSupportContract,
    RuntimeSupportProfile, RuntimeUsageSample, StartupDeadline,
};
use crate::workload::model::{ExecutionPlatform, IsolationMode};

type SharedRuntimeBackend = Arc<dyn RuntimeBackend + Send + Sync>;

/// Runtime instance row discovered while scanning one or more local runtime backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeDiscoveredInstance {
    pub runtime: RuntimeInstanceRef,
    pub info: RuntimeInfo,
}

#[derive(Clone)]
struct RuntimeSetEntry {
    kind: String,
    backend: Option<SharedRuntimeBackend>,
    unavailable: Arc<parking_lot::RwLock<Option<String>>>,
    disabled: Option<String>,
}

impl RuntimeSetEntry {
    /// Keeps unavailable registrations addressable without inventing an operational backend.
    fn backend(&self) -> RuntimeResult<&SharedRuntimeBackend> {
        self.backend.as_ref().ok_or_else(|| {
            RuntimeError::OperationFailed(format!(
                "runtime '{}' is unavailable: {}",
                self.kind,
                self.unavailable
                    .read()
                    .as_deref()
                    .unwrap_or("backend is not installed")
            ))
        })
    }
}

/// Inventory preserves per-backend failures so one backend cannot hide healthy instances.
pub struct RuntimeInventorySnapshot {
    pub instances: Vec<RuntimeDiscoveredInstance>,
    pub failed_backends: std::collections::BTreeMap<String, RuntimeError>,
}

/// Node-local runtime registry used to expose and route multiple backend implementations.
#[derive(Clone, Default)]
pub struct RuntimeSet {
    entries: Arc<Vec<RuntimeSetEntry>>,
    slot_releases: Arc<tokio::sync::Mutex<()>>,
    starting_gpus: Arc<parking_lot::Mutex<HashSet<String>>>,
}

/// Keep the assigned cards reserved until Docker can report the container
/// in its inventory, including while the sandbox helper is being checked.
pub(crate) struct GpuLaunchGuard<'a> {
    starting: &'a parking_lot::Mutex<HashSet<String>>,
    ids: &'a [String],
}

impl Drop for GpuLaunchGuard<'_> {
    /// End the temporary claim on every return path, including cancellation.
    fn drop(&mut self) {
        let mut starting = self.starting.lock();
        for id in self.ids {
            starting.remove(id);
        }
    }
}

impl RuntimeSet {
    /// Order runtime launch checks after in-flight slot and GPU releases.
    /// Acquire this before scheduler state locks so the two operations cannot deadlock.
    pub(crate) async fn slot_release_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.slot_releases.lock().await
    }

    /// Keeps durable runtime ownership authoritative while task records are being repaired.
    /// An unavailable backend blocks release because its surviving instances are unknown.
    pub fn owned_slots(&self) -> RuntimeResult<std::collections::BTreeMap<u64, uuid::Uuid>> {
        let mut slots = std::collections::BTreeMap::new();

        for entry in self.entries.iter() {
            for (slot, workload) in entry.backend()?.owned_slots()? {
                if slots
                    .insert(slot, workload)
                    .is_some_and(|previous| previous != workload)
                {
                    return Err(RuntimeError::OperationFailed(
                        "runtime instances disagree about scheduler slot ownership".into(),
                    ));
                }
            }
        }

        Ok(slots)
    }

    /// Checks all retained backends, including disabled backends that still own instances.
    pub fn owns_slot(&self, slot_id: u64) -> RuntimeResult<bool> {
        for entry in self.entries.iter() {
            if entry.backend()?.owns_slot(slot_id)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Include only enabled backends when preparing the node's VFIO inventory.
    pub(crate) fn vfio_gpus(&self) -> impl Iterator<Item = (&String, crate::gpu::GpuCapabilities)> {
        self.entries
            .iter()
            .filter(|entry| entry.disabled.is_none())
            .filter_map(|entry| entry.backend.as_ref())
            .flat_map(|backend| {
                backend.vfio_gpu_addresses().iter().map(|address| {
                    let capabilities = backend
                        .vfio_gpu_capabilities(address)
                        .cloned()
                        .unwrap_or_default();
                    (address, capabilities)
                })
            })
    }

    /// Wait for earlier releases before the caller checks reservation ownership.
    /// Later releases must see this claim before querying Docker.
    pub(crate) async fn begin_gpu_launch<'a>(
        &'a self,
        ids: &'a [String],
    ) -> RuntimeResult<GpuLaunchGuard<'a>> {
        let _release = self.slot_release_guard().await;
        let mut starting = self.starting_gpus.lock();
        if ids.iter().any(|id| starting.contains(id)) {
            return Err(RuntimeError::OperationFailed(
                "GPU launch already in progress".into(),
            ));
        }

        starting.extend(ids.iter().cloned());
        Ok(GpuLaunchGuard {
            starting: &self.starting_gpus,
            ids,
        })
    }

    /// Query each container runtime once for all cards in a release.
    /// An unavailable runtime cannot confirm that its containers are gone.
    pub(crate) async fn attached_gpu_uuids(&self) -> RuntimeResult<HashSet<String>> {
        let mut attached = HashSet::new();
        for entry in self.entries.iter() {
            attached.extend(entry.backend()?.attached_gpu_uuids().await?);
        }

        Ok(attached)
    }

    /// Check pending container launches and VM records before releasing a GPU.
    pub(crate) fn owns_gpu(&self, device_id: &str) -> RuntimeResult<bool> {
        if self.starting_gpus.lock().contains(device_id) {
            return Ok(true);
        }

        for entry in self.entries.iter() {
            if entry.backend()?.owns_gpu(device_id) {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Include durable runtime owners when reconstructing workload reservations.
    /// The scheduler also checks live Docker attachments at release time.
    pub(crate) fn owned_gpus(
        &self,
    ) -> RuntimeResult<std::collections::BTreeMap<String, uuid::Uuid>> {
        for entry in self.entries.iter() {
            entry.backend()?;
        }

        self.recovered_gpu_owners()
    }

    /// Restore claims from every runtime that started, including those disabled
    /// for new launches. An unrelated backend failure must not hide a surviving VM.
    pub(crate) fn recovered_gpu_owners(
        &self,
    ) -> RuntimeResult<std::collections::BTreeMap<String, uuid::Uuid>> {
        let mut devices = std::collections::BTreeMap::new();
        for backend in self
            .entries
            .iter()
            .filter_map(|entry| entry.backend.as_ref())
        {
            for (id, workload) in backend.owned_gpus() {
                if devices.insert(id, workload).is_some() {
                    return Err(RuntimeError::OperationFailed(
                        "multiple runtime instances own the same GPU".into(),
                    ));
                }
            }
        }

        Ok(devices)
    }

    /// Builds one runtime set from the provided backend registrations.
    pub fn new<I, S>(registrations: I) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = (S, SharedRuntimeBackend)>,
        S: Into<String>,
    {
        let mut entries = Vec::new();
        for (kind, backend) in registrations {
            let kind = kind.into().trim().to_string();
            if kind.is_empty() {
                return Err(RuntimeError::OperationFailed(
                    "runtime backend kind cannot be empty".to_string(),
                ));
            }
            if entries
                .iter()
                .any(|entry: &RuntimeSetEntry| entry.kind == kind)
            {
                return Err(RuntimeError::OperationFailed(format!(
                    "runtime backend kind '{kind}' is registered more than once"
                )));
            }

            entries.push(RuntimeSetEntry {
                unavailable: Arc::new(parking_lot::RwLock::new(None)),
                disabled: None,
                backend: Some(backend),
                kind,
            });
        }

        Ok(Self {
            entries: Arc::new(entries),
            ..Default::default()
        })
    }

    /// Retains a configured backend's identity and failure reason when it cannot be constructed.
    pub fn with_unavailable(mut self, kind: &str, reason: String) -> RuntimeResult<Self> {
        if kind.is_empty() || self.entry_by_kind(kind).is_some() {
            return Err(RuntimeError::OperationFailed(
                "unavailable runtime registration has an empty or duplicate kind".into(),
            ));
        }
        Arc::make_mut(&mut self.entries).push(RuntimeSetEntry {
            kind: kind.into(),
            backend: None,
            disabled: None,
            unavailable: Arc::new(parking_lot::RwLock::new(Some(reason))),
        });

        Ok(self)
    }

    /// Disables admission while preserving the backend needed to clean up existing instances.
    pub fn with_disabled(mut self, kind: &str, reason: String) -> RuntimeResult<Self> {
        let entry = Arc::make_mut(&mut self.entries)
            .iter_mut()
            .find(|entry| entry.kind == kind)
            .ok_or_else(|| {
                RuntimeError::OperationFailed(format!("runtime '{kind}' is not registered"))
            })?;
        entry.disabled = Some(reason);

        Ok(self)
    }

    /// Builds one runtime set containing exactly one backend registration.
    pub fn singleton(kind: impl Into<String>, backend: SharedRuntimeBackend) -> Self {
        Self::new([(kind.into(), backend)]).expect("runtime set singleton should be valid")
    }

    /// Simulates health publication races without requiring an actual runtime daemon failure.
    #[cfg(test)]
    pub(crate) fn set_unavailable(&self, kind: &str, reason: Option<String>) -> RuntimeResult<()> {
        let entry = self.entry_by_kind(kind).ok_or_else(|| {
            RuntimeError::OperationFailed(format!("unknown runtime backend '{kind}'"))
        })?;
        *entry.unavailable.write() = reason;

        Ok(())
    }

    /// Checks each backend independently before publishing the current admission contracts.
    pub async fn refresh_health(&self) {
        for entry in self.entries.iter() {
            let Some(backend) = entry.backend.as_ref() else {
                continue;
            };
            let result = tokio::time::timeout(Duration::from_secs(5), backend.check_health()).await;
            let unavailable = match result {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error.to_string()),
                Err(_) => Some("runtime health check timed out".into()),
            };
            let mut current = entry.unavailable.write();
            if *current != unavailable {
                match &unavailable {
                    Some(reason) => {
                        warn!(target: "task", backend = entry.kind, "runtime unavailable: {reason}")
                    }
                    None => {
                        tracing::info!(target: "task", backend = entry.kind, "runtime health recovered")
                    }
                }
                *current = unavailable;
            }
        }
    }

    /// Rechecks current local capabilities and the exact allowance used by remote admission.
    pub fn validate_assignment(
        &self,
        assignment: &crate::workload::execution::ExecutionAssignment,
    ) -> RuntimeResult<()> {
        let expected = &assignment.contract;
        if let Some(platform) = &assignment.platform {
            platform
                .validate(expected.execution_platform == ExecutionPlatform::MicroVm)
                .map_err(|error| RuntimeError::OperationFailed(error.to_string()))?;
            if !platform.matches_architecture(std::env::consts::ARCH) {
                return Err(RuntimeError::OperationFailed(
                    "saved platform architecture differs from the executing node".into(),
                ));
            }
        }

        let valid = self.advertised_support().contracts.iter().any(|current| {
            (expected.backend_kind.is_empty() || current.backend_kind == expected.backend_kind)
                && current.overhead == expected.overhead
                && current.supports(
                    expected.execution_platform,
                    expected.isolation_mode,
                    expected.isolation_profile.as_deref(),
                    &expected.feature_flags,
                )
        });
        if !valid {
            return Err(RuntimeError::OperationFailed(
                "assigned runtime contract is unavailable on this node".into(),
            ));
        }
        let resources = expected.overhead.reserve_workload(
            assignment.resources.application_cpu_millis,
            assignment.resources.application_memory_bytes,
            expected.execution_platform == ExecutionPlatform::MicroVm,
            expected.feature_flags.iter().any(|flag| flag == "gpu"),
        )?;
        if resources != assignment.resources {
            return Err(RuntimeError::OperationFailed(
                "assigned runtime resource totals do not match their allowance".into(),
            ));
        }

        Ok(())
    }

    /// Returns true if this node registered the backend and allows it to run new workloads.
    /// A failed health check pauses launches but leaves the backend enabled.
    pub(crate) fn is_backend_enabled(&self, kind: &str) -> bool {
        self.entry_by_kind(kind)
            .is_some_and(|entry| entry.backend.is_some() && entry.disabled.is_none())
    }

    /// Exposes why one registered backend cannot admit work without hiding its inventory.
    pub fn unavailable_reason(&self, kind: &str) -> Option<String> {
        self.entry_by_kind(kind).and_then(|entry| {
            entry
                .disabled
                .clone()
                .or_else(|| entry.unavailable.read().clone())
        })
    }

    /// Freezes backend ownership before image preparation so health changes cannot reroute creation.
    pub fn select(&self, requirements: &RuntimeSupportContract) -> RuntimeResult<RuntimeSelection> {
        let entry = if requirements.backend_kind.is_empty() {
            self.select_backend_for_requirements(
                requirements.execution_platform,
                requirements.isolation_mode,
                requirements.isolation_profile.as_deref(),
                &requirements.feature_flags,
            )?
        } else {
            self.entry_by_kind(&requirements.backend_kind)
                .ok_or_else(|| {
                    RuntimeError::OperationFailed(
                        "assigned runtime backend is not registered".into(),
                    )
                })?
        };

        let selected = RuntimeSelection {
            registry: self.clone(),
            kind: entry.kind.clone(),
            requirements: requirements.clone(),
        };
        selected.entry()?;

        Ok(selected)
    }

    /// Returns the aggregated runtime support advertised by this node.
    pub fn advertised_support(&self) -> RuntimeSupportProfile {
        RuntimeSupportProfile::from_contracts(
            self.entries
                .iter()
                .filter(|entry| entry.disabled.is_none() && entry.unavailable.read().is_none())
                .flat_map(|entry| {
                    entry
                        .backend
                        .iter()
                        .flat_map(|backend| backend.advertised_support().contracts)
                        .map(|mut contract| {
                            contract.backend_kind = entry.kind.clone();
                            contract
                        })
                }),
        )
    }

    /// Returns the union of runtime capabilities exposed by the registered backend set.
    pub fn capabilities(&self) -> RuntimeCapabilities {
        self.entries
            .iter()
            .filter(|entry| entry.disabled.is_none() && entry.unavailable.read().is_none())
            .fold(RuntimeCapabilities::default(), |current, entry| {
                entry
                    .backend
                    .as_ref()
                    .map_or(current, |backend| current.merged(backend.capabilities()))
            })
    }

    /// Returns the backend capabilities used for the provided execution requirements.
    pub fn capabilities_for_requirements(
        &self,
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
        feature_flags: &[String],
    ) -> Option<RuntimeCapabilities> {
        self.select_backend_for_requirements(
            execution_platform,
            isolation_mode,
            isolation_profile,
            feature_flags,
        )
        .ok()
        .and_then(|entry| entry.backend.as_ref().map(|backend| backend.capabilities()))
    }

    /// Returns the backend capabilities for one runtime reference, if the backend is registered.
    pub fn capabilities_for_runtime(
        &self,
        runtime: &RuntimeInstanceRef,
    ) -> Option<RuntimeCapabilities> {
        self.entry_by_kind(&runtime.backend_kind)
            .and_then(|entry| entry.backend.as_ref().map(|backend| backend.capabilities()))
    }

    /// Creates one runtime instance on the backend selected by the requested execution contract.
    pub async fn create_instance(
        &self,
        request: RuntimeCreateRequest,
    ) -> RuntimeResult<RuntimeInstanceRef> {
        let requirements = RuntimeSupportContract::new(
            request.execution_platform,
            request.isolation_mode,
            request.isolation_profile.as_deref(),
        )
        .with_features(request.required_features.iter().cloned());
        let mut request = request;
        request.isolation_profile = requirements.isolation_profile.clone();
        request.required_features = requirements.feature_flags.clone();
        self.select(&requirements)?.create_instance(request).await
    }

    /// Prepares the selected backend's devices before the network layer attaches host links.
    pub async fn prepare_instance(&self, runtime: &RuntimeInstanceRef) -> RuntimeResult<()> {
        let result = self
            .backend_for_runtime(runtime)?
            .prepare_instance(&runtime.handle)
            .await;
        if let Err(error) = &result {
            crate::observability::metrics::record_runtime_failure("prepare", error);
        }
        result
    }

    /// Resolves a target for one network rather than sharing a namespace target across all NICs.
    pub async fn network_attachment_target(
        &self,
        runtime: &RuntimeInstanceRef,
        network_id: uuid::Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        let result = self
            .backend_for_runtime(runtime)?
            .network_attachment_target(&runtime.handle, network_id)
            .await;
        if let Err(error) = &result {
            crate::observability::metrics::record_runtime_failure("network_target", error);
        }
        result
    }

    /// Completes guest or process network configuration before workload startup is committed.
    pub async fn configure_instance_networks(
        &self,
        runtime: &RuntimeInstanceRef,
        networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        let result = self
            .backend_for_runtime(runtime)?
            .configure_instance_networks(&runtime.handle, networks)
            .await;
        if let Err(error) = &result {
            crate::observability::metrics::record_runtime_failure("configure_networks", error);
        }
        result
    }

    /// Starts a prepared workload after its network configuration succeeds.
    pub async fn start_instance(&self, runtime: &RuntimeInstanceRef) -> RuntimeResult<()> {
        match self
            .backend_for_runtime(runtime)?
            .start_instance(&runtime.handle)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("start", &error);
                Err(error)
            }
        }
    }

    /// Stops one known runtime instance.
    pub async fn stop_instance(
        &self,
        runtime: &RuntimeInstanceRef,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        match self
            .backend_for_runtime(runtime)?
            .stop_instance(&runtime.handle, timeout)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("stop", &error);
                Err(error)
            }
        }
    }

    /// Lets daemon shutdown release devices without deleting the disk reserved for a pending retry.
    pub async fn release_stopped_boot(&self, runtime: &RuntimeInstanceRef) -> RuntimeResult<()> {
        self.backend_for_runtime(runtime)?
            .release_stopped_boot(&runtime.handle)
            .await
    }

    /// Restarts one known runtime instance.
    pub async fn restart_instance(
        &self,
        runtime: &RuntimeInstanceRef,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        match self
            .backend_for_runtime(runtime)?
            .restart_instance(&runtime.handle, timeout)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("restart", &error);
                Err(error)
            }
        }
    }

    /// Removes one known runtime instance.
    pub async fn remove_instance(
        &self,
        runtime: &RuntimeInstanceRef,
        force: bool,
        remove_volumes: bool,
    ) -> RuntimeResult<()> {
        match self
            .backend_for_runtime(runtime)?
            .remove_instance(&runtime.handle, force, remove_volumes)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("remove", &error);
                Err(error)
            }
        }
    }

    /// Executes one non-interactive command inside one known runtime instance.
    pub async fn exec_instance(
        &self,
        runtime: &RuntimeInstanceRef,
        command: &[String],
        timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        match self
            .backend_for_runtime(runtime)?
            .exec_instance(&runtime.handle, command, timeout)
            .await
        {
            Ok(result) => Ok(result),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("exec", &error);
                Err(error)
            }
        }
    }

    /// Starts one interactive exec session inside one known runtime instance.
    pub async fn exec_instance_stream(
        &self,
        runtime: &RuntimeInstanceRef,
        options: &RuntimeExecOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.backend_for_runtime(runtime)?
            .exec_instance_stream(&runtime.handle, options, output_tx, input_rx)
            .await
    }

    /// Streams logs from one known runtime instance.
    pub async fn stream_instance_logs(
        &self,
        runtime: &RuntimeInstanceRef,
        options: &RuntimeLogsOptions,
        logs_tx: MpscSender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        self.backend_for_runtime(runtime)?
            .stream_instance_logs(&runtime.handle, options, logs_tx)
            .await
    }

    /// Attaches to one known runtime instance.
    pub async fn attach_instance(
        &self,
        runtime: &RuntimeInstanceRef,
        options: &RuntimeAttachOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        self.backend_for_runtime(runtime)?
            .attach_instance(&runtime.handle, options, output_tx, input_rx)
            .await
    }

    /// Returns inspect metadata for one known runtime instance.
    pub async fn inspect_instance(
        &self,
        runtime: &RuntimeInstanceRef,
    ) -> RuntimeResult<RuntimeInfo> {
        match self
            .backend_for_runtime(runtime)?
            .inspect_instance(&runtime.handle)
            .await
        {
            Ok(info) => Ok(info),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("inspect", &error);
                Err(error)
            }
        }
    }

    /// Returns a point-in-time usage sample for one known runtime instance.
    pub async fn sample_instance_usage(
        &self,
        runtime: &RuntimeInstanceRef,
    ) -> RuntimeResult<RuntimeUsageSample> {
        match self
            .backend_for_runtime(runtime)?
            .sample_instance_usage(&runtime.handle)
            .await
        {
            Ok(sample) => Ok(sample),
            Err(error) => {
                crate::observability::metrics::record_runtime_failure("usage", &error);
                Err(error)
            }
        }
    }

    /// Returns inspect metadata for one named runtime instance across matching backends.
    pub async fn inspect_named_instance(
        &self,
        name: &str,
        requirements: &RuntimeSupportContract,
    ) -> RuntimeResult<Option<RuntimeDiscoveredInstance>> {
        if !requirements.backend_kind.is_empty() {
            return self
                .find_instance_on_backend(&requirements.backend_kind, name)
                .await;
        }

        let entries = self.matching_backends(
            requirements.execution_platform,
            requirements.isolation_mode,
            requirements.isolation_profile.as_deref(),
            &requirements.feature_flags,
        );
        if entries.is_empty() {
            return Ok(None);
        }

        let mut last_error = None;
        for entry in entries {
            match entry.backend()?.inspect_instance(name).await {
                Ok(info) => {
                    let handle = if info.id.is_empty() {
                        name.to_string()
                    } else {
                        info.id.clone()
                    };
                    return Ok(Some(RuntimeDiscoveredInstance {
                        runtime: RuntimeInstanceRef::new(entry.kind.clone(), handle),
                        info,
                    }));
                }
                Err(RuntimeError::NotFound(_)) => {}
                Err(error) => {
                    last_error = Some(error);
                    break;
                }
            }
        }

        if last_error.is_none() {
            for entry in self.matching_backends(
                requirements.execution_platform,
                requirements.isolation_mode,
                requirements.isolation_profile.as_deref(),
                &requirements.feature_flags,
            ) {
                let listed = entry
                    .backend()?
                    .list_instances(RuntimeListScope::Workloads)
                    .await?;
                if let Some(info) = listed
                    .into_iter()
                    .find(|info| info.name == name || info.id == name)
                {
                    let handle = if info.id.is_empty() {
                        name.to_string()
                    } else {
                        info.id.clone()
                    };
                    return Ok(Some(RuntimeDiscoveredInstance {
                        runtime: RuntimeInstanceRef::new(entry.kind.clone(), handle),
                        info,
                    }));
                }
            }
        }

        match last_error {
            Some(error) => Err(error),
            None => Ok(None),
        }
    }

    /// Resolves a saved backend's instance without consulting another backend after a restart.
    /// Listing handles backends which accept opaque IDs but cannot inspect by name directly.
    async fn find_instance_on_backend(
        &self,
        kind: &str,
        name: &str,
    ) -> RuntimeResult<Option<RuntimeDiscoveredInstance>> {
        let entry = self.entry_by_kind(kind).ok_or_else(|| {
            RuntimeError::OperationFailed(format!("runtime '{kind}' is not registered"))
        })?;
        let backend = entry.backend()?;
        let info = match backend.inspect_instance(name).await {
            Ok(info) => Some(info),
            Err(RuntimeError::NotFound(_)) => backend
                .list_instances(RuntimeListScope::Workloads)
                .await?
                .into_iter()
                .find(|info| info.name == name || info.id == name),
            Err(error) => return Err(error),
        };

        Ok(info.map(|info| {
            let handle = if info.id.is_empty() {
                name.to_string()
            } else {
                info.id.clone()
            };
            RuntimeDiscoveredInstance {
                runtime: RuntimeInstanceRef::new(kind, handle),
                info,
            }
        }))
    }

    /// Builds one backend-qualified runtime reference from a deterministic instance name.
    ///
    /// This preserves name-addressable workflows such as log streaming after daemon restarts
    /// while still selecting the backend from the exact execution contract instead of guessing.
    pub fn named_runtime_ref(
        &self,
        name: &str,
        requirements: &RuntimeSupportContract,
    ) -> RuntimeResult<RuntimeInstanceRef> {
        if !requirements.backend_kind.is_empty() {
            self.entry_by_kind(&requirements.backend_kind)
                .ok_or_else(|| {
                    RuntimeError::OperationFailed(
                        "assigned runtime backend is not registered".into(),
                    )
                })?;
            return Ok(RuntimeInstanceRef::new(&requirements.backend_kind, name));
        }
        let entry = self.select_backend_for_requirements(
            requirements.execution_platform,
            requirements.isolation_mode,
            requirements.isolation_profile.as_deref(),
            &requirements.feature_flags,
        )?;
        Ok(RuntimeInstanceRef::new(
            entry.kind.clone(),
            name.to_string(),
        ))
    }

    /// Requires a complete inventory for operations such as shared volume cleanup.
    pub async fn list_instances(
        &self,
        scope: RuntimeListScope,
    ) -> RuntimeResult<Vec<RuntimeDiscoveredInstance>> {
        let inventory = self.inventory(scope).await;
        if let Some(error) = inventory.failed_backends.into_values().next() {
            return Err(error);
        }

        Ok(inventory.instances)
    }

    /// Lists each backend independently without treating a failed listing as an empty backend.
    pub async fn inventory(&self, scope: RuntimeListScope) -> RuntimeInventorySnapshot {
        let mut inventory = RuntimeInventorySnapshot {
            instances: Vec::new(),
            failed_backends: Default::default(),
        };
        for entry in self.entries.iter() {
            let listed = match entry.backend() {
                Ok(backend) => {
                    tokio::time::timeout(Duration::from_secs(5), backend.list_instances(scope))
                        .await
                        .unwrap_or(Err(RuntimeError::Timeout))
                }
                Err(error) => Err(error),
            };
            match listed {
                Ok(instances) => inventory
                    .instances
                    .extend(instances.into_iter().map(|info| {
                        let handle = if info.id.is_empty() {
                            info.name.clone()
                        } else {
                            info.id.clone()
                        };
                        RuntimeDiscoveredInstance {
                            runtime: RuntimeInstanceRef::new(&entry.kind, handle),
                            info,
                        }
                    })),
                Err(error) => {
                    inventory.failed_backends.insert(entry.kind.clone(), error);
                }
            }
        }

        inventory
    }

    /// Returns whether the named image already exists in the selected backend image store.
    pub async fn image_present(
        &self,
        image: &str,
        requirements: &RuntimeSupportContract,
    ) -> RuntimeResult<bool> {
        self.select(requirements)?.image_present(image).await
    }

    /// Checks that credentials match the image before pulling it through the selected backend.
    pub async fn pull_image(
        &self,
        image: &str,
        requirements: &RuntimeSupportContract,
        registry_auth: Option<&RegistryAuth>,
    ) -> RuntimeResult<()> {
        self.select(requirements)?
            .pull_image(image, registry_auth)
            .await
    }

    /// Keeps event recovery active for registered drivers even when they start unavailable.
    pub fn has_lifecycle_events(&self) -> bool {
        self.entries.iter().any(|entry| {
            entry
                .backend
                .as_ref()
                .is_some_and(|backend| backend.capabilities().lifecycle_events)
        })
    }

    /// Owns per-backend event streams through downtime and stops them when the manager closes.
    pub async fn watch_runtime_events(
        &self,
        events_tx: MpscSender<RuntimeInstanceRef>,
    ) -> RuntimeResult<()> {
        let mut watchers = tokio::task::JoinSet::new();
        for entry in self.entries.iter() {
            let Some(backend) = &entry.backend else {
                continue;
            };
            if !backend.capabilities().lifecycle_events {
                continue;
            }
            let backend = backend.clone();
            let availability = entry.unavailable.clone();
            let events = RuntimeEvents::new(entry.kind.clone(), events_tx.clone());
            watchers.spawn(async move {
                tokio::select! {
                    _ = events.closed() => {}
                    _ = async {
                        loop {
                            // Release the health lock before waiting on a stream that may stay open.
                            let available = availability.read().is_none();
                            if available && let Err(error) = backend.watch_runtime_events(events.clone()).await {
                                warn!(target: "task", "runtime event watcher disconnected: {error}");
                            }
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    } => {}
                }
            });
        }
        while watchers.join_next().await.is_some() {}

        Ok(())
    }

    /// Returns the runtime contracts supported by the currently registered backend set.
    pub fn supported_contracts(&self) -> Vec<RuntimeSupportContract> {
        self.advertised_support().contracts
    }

    /// Chooses the first healthy driver whose complete contract satisfies this launch.
    fn select_backend_for_requirements(
        &self,
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
        feature_flags: &[String],
    ) -> RuntimeResult<&RuntimeSetEntry> {
        self.matching_backends(
            execution_platform,
            isolation_mode,
            isolation_profile,
            feature_flags,
        )
        .into_iter()
        .next()
        .ok_or_else(|| {
            RuntimeError::OperationFailed(format!(
                "no local runtime backend supports platform={} isolation={} profile={:?} features={feature_flags:?}",
                execution_platform.as_str(),
                isolation_mode.as_str(),
                isolation_profile,
            ))
        })
    }

    /// Filters registrations without combining features from different drivers.
    fn matching_backends(
        &self,
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
        feature_flags: &[String],
    ) -> Vec<&RuntimeSetEntry> {
        self.entries
            .iter()
            .filter(|entry| {
                entry.disabled.is_none()
                    && entry.unavailable.read().is_none()
                    && entry.backend.as_ref().is_some_and(|backend| {
                        backend.advertised_support().supports_requirements(
                            execution_platform,
                            isolation_mode,
                            isolation_profile,
                            feature_flags,
                        )
                    })
            })
            .collect()
    }

    /// Routes existing instance operations to their owner even during admission withdrawal.
    fn backend_for_runtime(
        &self,
        runtime: &RuntimeInstanceRef,
    ) -> RuntimeResult<&SharedRuntimeBackend> {
        self.entry_by_kind(&runtime.backend_kind)
            .ok_or_else(|| {
                RuntimeError::OperationFailed(format!(
                    "runtime backend '{}' is not registered on this node",
                    runtime.backend_kind
                ))
            })?
            .backend()
    }

    /// Looks up saved backend identity for launch recovery and instance cleanup.
    fn entry_by_kind(&self, kind: &str) -> Option<&RuntimeSetEntry> {
        self.entries.iter().find(|entry| entry.kind == kind)
    }
}

/// Backend ownership retained by a launch from image inspection through instance creation.
#[derive(Clone)]
pub struct RuntimeSelection {
    registry: RuntimeSet,
    kind: String,
    requirements: RuntimeSupportContract,
}

impl RuntimeSelection {
    /// Identifies the selected backend for local launch recovery records.
    pub fn backend_kind(&self) -> &str {
        &self.kind
    }

    /// Starts the selected backend's budget before preparing its immutable launch files.
    pub(crate) fn startup_deadline(&self) -> RuntimeResult<StartupDeadline> {
        let timeout = self.entry()?.backend()?.startup_timeout();

        Ok(timeout.map_or_else(StartupDeadline::default, StartupDeadline::after))
    }

    /// Rechecks this backend's current support without selecting a replacement.
    fn entry(&self) -> RuntimeResult<&RuntimeSetEntry> {
        let entry = self
            .registry
            .entry_by_kind(&self.kind)
            .ok_or_else(|| RuntimeError::OperationFailed("selected runtime was removed".into()))?;
        if let Some(reason) = entry.disabled.as_ref() {
            return Err(RuntimeError::OperationFailed(reason.clone()));
        }
        if let Some(reason) = entry.unavailable.read().as_ref() {
            return Err(RuntimeError::OperationFailed(format!(
                "runtime '{}' is unavailable: {reason}",
                self.kind
            )));
        }
        if !entry.backend()?.advertised_support().supports_requirements(
            self.requirements.execution_platform,
            self.requirements.isolation_mode,
            self.requirements.isolation_profile.as_deref(),
            &self.requirements.feature_flags,
        ) {
            return Err(RuntimeError::OperationFailed(
                "selected runtime withdrew the launch contract".into(),
            ));
        }

        Ok(entry)
    }

    /// Checks only the selected backend's image store, preserving launch ownership.
    pub async fn image_present(&self, image: &str) -> RuntimeResult<bool> {
        self.entry()?.backend()?.image_present(image).await
    }

    /// Pulls into the selected backend even if another registered backend later becomes preferable.
    pub async fn pull_image(&self, image: &str, auth: Option<&RegistryAuth>) -> RuntimeResult<()> {
        if let Some(auth) = auth {
            auth.validate_image(image)?;
        }
        self.entry()?.backend()?.pull_image(image, auth).await
    }

    /// Reuse a named instance only when the selected backend and the
    /// container's physical GPU bindings still match the launch.
    pub(crate) async fn find_existing_instance(
        &self,
        request: &RuntimeCreateRequest,
    ) -> RuntimeResult<Option<RuntimeInstanceRef>> {
        let Some(instance) = self
            .registry
            .find_instance_on_backend(&self.kind, &request.name)
            .await?
        else {
            return Ok(None);
        };

        if request.execution_platform == ExecutionPlatform::Oci {
            super::oci::docker::verify_gpu_binding(
                &instance.info.labels,
                request.gpu_device_ids.as_deref().unwrap_or_default(),
            )?;
        }

        Ok(Some(instance.runtime))
    }

    /// Creates on the same backend that prepared the image, or fails after withdrawal.
    pub async fn create_instance(
        &self,
        request: RuntimeCreateRequest,
    ) -> RuntimeResult<RuntimeInstanceRef> {
        match (&request.image, request.execution_platform) {
            (super::records::RuntimeImage::Oci(_), ExecutionPlatform::Oci) => {}
            (super::records::RuntimeImage::Prepared(image), ExecutionPlatform::MicroVm) => {
                if !request.ports.is_empty() {
                    return Err(RuntimeError::OperationFailed(
                        "microVM execution cannot use direct host ports".into(),
                    ));
                }

                if request.reservation.is_none()
                    || request.attachments.iter().any(|attachment| {
                        matches!(
                            attachment.source,
                            super::records::RuntimeAttachmentSource::HostPath(_)
                        )
                    })
                {
                    return Err(RuntimeError::OperationFailed("microVM creation requires an admitted resource reservation and block attachments".into()));
                }
                if image.architecture != std::env::consts::ARCH {
                    return Err(RuntimeError::OperationFailed(
                        "prepared image architecture differs from the executing node".into(),
                    ));
                }

                if image.is_private() {
                    return Err(RuntimeError::OperationFailed(
                        "microVM execution requires a verified base image so its backend owns private disk allocation".into(),
                    ));
                }
            }
            _ => {
                return Err(RuntimeError::OperationFailed(
                    "runtime image preparation does not match the selected backend".into(),
                ));
            }
        }

        if let Some(resources) = request.reservation {
            let mut contract = self.requirements.clone();
            contract.backend_kind = self.kind.clone();
            contract.overhead = resources.overhead;
            self.registry.validate_assignment(
                &crate::workload::execution::ExecutionAssignment {
                    platform: None,
                    contract,
                    resources,
                },
            )?;
            if request.resource_limits.cpu_millis != Some(resources.application_cpu_millis)
                || request.resource_limits.memory_bytes != Some(resources.application_memory_bytes)
            {
                return Err(RuntimeError::OperationFailed(
                    "runtime application limits differ from the admitted reservation".into(),
                ));
            }
        }

        let entry = self.entry()?;
        if request.execution_platform != self.requirements.execution_platform
            || request.isolation_mode != self.requirements.isolation_mode
            || request.isolation_profile != self.requirements.isolation_profile
            || request.required_features != self.requirements.feature_flags
        {
            return Err(RuntimeError::OperationFailed(
                "launch request changed after backend selection".into(),
            ));
        }
        let handle = entry
            .backend()?
            .create_instance(request)
            .await
            .inspect_err(|error| {
                crate::observability::metrics::record_runtime_failure("create", error);
            })?;

        Ok(RuntimeInstanceRef::new(self.kind.clone(), handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::types::RuntimeStateInfo;
    use async_trait::async_trait;

    const SANDBOXED_OCI_PROFILE: &str = "sandboxed-oci";

    /// Backend downtime cannot move creation away from the backend which already pulled the image.
    #[tokio::test]
    async fn selected_backend_withdrawal_does_not_fall_back() {
        let first = Arc::new(StubRuntimeBackend::default());
        let second = Arc::new(StubRuntimeBackend::default());
        let runtimes = RuntimeSet::new([
            ("first", first.clone() as SharedRuntimeBackend),
            ("second", second.clone() as SharedRuntimeBackend),
        ])
        .expect("runtime registry");
        let requirements =
            RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Standard, None);
        let selected = runtimes.select(&requirements).expect("select backend");

        selected
            .pull_image("image", None)
            .await
            .expect("pull image");
        runtimes
            .set_unavailable("first", Some("daemon unavailable".into()))
            .expect("withdraw first");
        let result = selected
            .create_instance(RuntimeCreateRequest {
                name: "workload".into(),
                image: "image".to_string().into(),
                ..Default::default()
            })
            .await;

        assert!(result.is_err());
        assert_eq!(first.pulled.lock().await.as_slice(), &["image"]);
        assert!(first.created.lock().await.is_empty());
        assert!(second.created.lock().await.is_empty());
        assert!(
            runtimes
                .advertised_support()
                .supports_execution_platform(ExecutionPlatform::Oci)
        );

        runtimes
            .set_unavailable("first", None)
            .expect("restore first");
        assert!(
            selected
                .create_instance(RuntimeCreateRequest {
                    name: "workload".into(),
                    image: "image".to_string().into(),
                    ..Default::default()
                })
                .await
                .is_ok()
        );
    }

    /// Disabled or missing backends remain addressable without hiding healthy inventory.
    #[tokio::test]
    async fn unavailable_registration_preserves_inventory_failures() {
        let backend = Arc::new(StubRuntimeBackend::default());
        let runtimes = RuntimeSet::singleton("docker", backend)
            .with_unavailable("firecracker", "backend not installed".into())
            .expect("unavailable registration")
            .with_disabled("docker", "operator disabled admission".into())
            .expect("disable admission");

        assert!(!runtimes.is_backend_enabled("docker"));
        assert!(!runtimes.is_backend_enabled("firecracker"));
        assert!(runtimes.advertised_support().contracts.is_empty());
        assert!(
            runtimes
                .inspect_instance(&RuntimeInstanceRef::new("docker", "existing"))
                .await
                .is_ok()
        );
        let inventory = runtimes.inventory(RuntimeListScope::All).await;

        assert!(inventory.failed_backends.contains_key("firecracker"));
        assert!(!inventory.failed_backends.contains_key("docker"));
        assert!(
            runtimes
                .list_instances(RuntimeListScope::All)
                .await
                .is_err()
        );
    }

    /// Docker downtime leaves the independent Firecracker contract available on the same node.
    #[tokio::test]
    async fn backend_health_is_independent_for_oci_and_microvm() {
        let overhead = super::super::resources::RuntimeOverhead {
            generation: 1,
            max_vcpus: 32,
            ..Default::default()
        };
        let support = RuntimeSupportProfile::from_firecracker_contracts(overhead, ["logs"], false);
        let runtimes = RuntimeSet::new([
            (
                "docker",
                Arc::new(StubRuntimeBackend::default()) as SharedRuntimeBackend,
            ),
            (
                "firecracker",
                Arc::new(StubRuntimeBackend::with_support(support)) as SharedRuntimeBackend,
            ),
        ])
        .expect("mixed runtime registry");

        runtimes
            .set_unavailable("docker", Some("daemon stopped".into()))
            .expect("withdraw Docker");

        let profile = runtimes.advertised_support();
        let selected = runtimes
            .select(&RuntimeSupportContract::new(
                ExecutionPlatform::MicroVm,
                IsolationMode::Standard,
                None,
            ))
            .expect("select healthy Firecracker");

        assert!(
            runtimes.is_backend_enabled("docker"),
            "Docker can resume work when the daemon responds again"
        );
        assert!(!profile.supports_execution_platform(ExecutionPlatform::Oci));

        assert_eq!(selected.backend_kind(), "firecracker");
        assert!(profile.supports_execution_platform(ExecutionPlatform::MicroVm));
    }

    /// A host directory cannot cross the typed boundary into a guest disk launch.
    #[tokio::test]
    async fn microvm_rejects_host_directory_attachments_before_creation() {
        use super::super::records::{
            PreparedImage, RuntimeAttachment, RuntimeAttachmentSource, RuntimeImage,
        };
        use super::super::resources::{RuntimeOverhead, RuntimeStorageBudget};

        let overhead = RuntimeOverhead {
            generation: 1,
            max_vcpus: 32,
            ..Default::default()
        };
        let support =
            RuntimeSupportProfile::from_firecracker_contracts(overhead, ["mounts"], false);
        let backend = Arc::new(StubRuntimeBackend::with_support(support));
        let runtimes = RuntimeSet::singleton("firecracker", backend.clone());
        let storage = RuntimeStorageBudget::new(4096)
            .reserve(4096)
            .expect("reserve image bytes");
        let image = PreparedImage::new(
            "sha256:test".into(),
            std::env::consts::ARCH.into(),
            "/cache/root.ext4".into(),
            4096,
            "test".into(),
            storage,
        );

        let result = runtimes
            .create_instance(RuntimeCreateRequest {
                image: RuntimeImage::Prepared(image.into()),
                execution_platform: ExecutionPlatform::MicroVm,
                isolation_profile: Some("firecracker".into()),
                reservation: Some(
                    overhead
                        .reserve(1000, 1024 * 1024, true)
                        .expect("reserve guest"),
                ),
                attachments: vec![RuntimeAttachment {
                    id: uuid::Uuid::new_v4(),
                    source: RuntimeAttachmentSource::HostPath("/host".into()),
                    target: "/guest".into(),
                    read_only: true,
                }],
                ..Default::default()
            })
            .await;

        assert!(result.is_err());
        assert!(backend.created.lock().await.is_empty());
    }

    /// A node can bootstrap without Docker while admitting no work until a backend is healthy.
    #[test]
    fn empty_registry_has_no_implicit_oci_support() {
        let runtimes =
            RuntimeSet::new(Vec::<(String, SharedRuntimeBackend)>::new()).expect("empty registry");

        assert!(runtimes.advertised_support().contracts.is_empty());
        assert!(
            runtimes
                .select(&RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Standard,
                    None
                ))
                .is_err()
        );
    }

    /// An unavailable driver must not leave retry tasks alive after workload management stops.
    #[tokio::test]
    async fn event_watchers_stop_when_the_receiver_closes() {
        let backend = Arc::new(StubRuntimeBackend {
            lifecycle_events: true,
            ..Default::default()
        });
        let runtimes = RuntimeSet::singleton("test", backend);
        runtimes
            .set_unavailable("test", Some("backend stopped".into()))
            .expect("withdraw driver");
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        drop(receiver);

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            runtimes.watch_runtime_events(sender),
        )
        .await;

        assert!(result.expect("watcher shutdown deadline").is_ok());
        assert!(runtimes.has_lifecycle_events());
    }

    #[derive(Default)]
    struct StubRuntimeBackend {
        lifecycle_events: bool,
        support: Option<RuntimeSupportProfile>,
        created: tokio::sync::Mutex<Vec<RuntimeCreateRequest>>,
        pulled: tokio::sync::Mutex<Vec<String>>,
    }

    impl StubRuntimeBackend {
        /// Assigns concrete contracts so routing tests can distinguish backend capabilities.
        fn with_support(support: RuntimeSupportProfile) -> Self {
            Self {
                lifecycle_events: false,
                support: Some(support),
                created: tokio::sync::Mutex::new(Vec::new()),
                pulled: tokio::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl RuntimeBackend for StubRuntimeBackend {
        /// Enables event recovery fixtures without requiring a running container daemon.
        fn capabilities(&self) -> RuntimeCapabilities {
            RuntimeCapabilities {
                lifecycle_events: self.lifecycle_events,
                ..Default::default()
            }
        }

        async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<String> {
            self.created.lock().await.push(request.clone());
            Ok(format!("{}-instance", request.name))
        }

        /// Accepts preparation without creating host devices in backend selection tests.
        async fn prepare_instance(&self, _runtime_id: &str) -> RuntimeResult<()> {
            Ok(())
        }

        /// Accepts final startup after the manager has configured this synthetic runtime.
        async fn start_instance(&self, _runtime_id: &str) -> RuntimeResult<()> {
            Ok(())
        }

        /// Supplies the synthetic namespace when a routing test requests an attachment target.
        async fn network_attachment_target(
            &self,
            runtime_id: &str,
            _network_id: uuid::Uuid,
        ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
            let info = self.inspect_instance(runtime_id).await?;
            Ok(info
                .state
                .pid
                .filter(|pid| *pid > 0)
                .and_then(|pid| i32::try_from(pid).ok())
                .map(RuntimeAttachmentTarget::NetworkNamespacePid))
        }

        /// Accepts network settings without changing host devices in backend selection tests.
        async fn configure_instance_networks(
            &self,
            _runtime_id: &str,
            _networks: &[RuntimeNetworkConfig],
        ) -> RuntimeResult<()> {
            Ok(())
        }

        async fn stop_instance(
            &self,
            _runtime_id: &str,
            _timeout: Option<Duration>,
        ) -> RuntimeResult<()> {
            Ok(())
        }

        async fn restart_instance(
            &self,
            _runtime_id: &str,
            _timeout: Option<Duration>,
        ) -> RuntimeResult<()> {
            Ok(())
        }

        async fn remove_instance(
            &self,
            _runtime_id: &str,
            _force: bool,
            _remove_volumes: bool,
        ) -> RuntimeResult<()> {
            Ok(())
        }

        async fn list_instances(
            &self,
            _scope: RuntimeListScope,
        ) -> RuntimeResult<Vec<RuntimeInfo>> {
            Ok(Vec::new())
        }

        async fn inspect_instance(&self, runtime_id: &str) -> RuntimeResult<RuntimeInfo> {
            Ok(RuntimeInfo {
                id: runtime_id.to_string(),
                name: runtime_id.to_string(),
                image: "stub".to_string(),
                status: "running".to_string(),
                state: RuntimeStateInfo {
                    running: Some(true),
                    ..Default::default()
                },
                ..Default::default()
            })
        }

        async fn pull_image(
            &self,
            image: &str,
            _registry_auth: Option<&RegistryAuth>,
        ) -> RuntimeResult<()> {
            self.pulled.lock().await.push(image.to_string());
            Ok(())
        }

        fn advertised_support(&self) -> RuntimeSupportProfile {
            self.support.clone().unwrap_or_default()
        }
    }

    #[test]
    fn runtime_set_preserves_exact_backend_contracts() {
        let standard_oci_support = RuntimeSupportProfile::from_exact_contracts(
            [RuntimeSupportContract::new(
                ExecutionPlatform::Oci,
                IsolationMode::Standard,
                None,
            )],
            ["logs"],
        );
        let sandboxed_oci_support = RuntimeSupportProfile::from_exact_contracts(
            [RuntimeSupportContract::new(
                ExecutionPlatform::Oci,
                IsolationMode::Sandboxed,
                Some(SANDBOXED_OCI_PROFILE),
            )],
            ["exec"],
        );

        let runtime_set = RuntimeSet::new([
            (
                "oci-standard",
                Arc::new(StubRuntimeBackend::with_support(standard_oci_support))
                    as SharedRuntimeBackend,
            ),
            (
                "oci-sandboxed",
                Arc::new(StubRuntimeBackend::with_support(sandboxed_oci_support))
                    as SharedRuntimeBackend,
            ),
        ])
        .expect("runtime set");
        let support = runtime_set.advertised_support();

        assert!(support.supports_requirements(
            ExecutionPlatform::Oci,
            IsolationMode::Standard,
            None,
            &[],
        ));
        assert!(support.supports_requirements(
            ExecutionPlatform::Oci,
            IsolationMode::Sandboxed,
            Some(SANDBOXED_OCI_PROFILE),
            &[],
        ));
        assert!(!support.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Sandboxed,
            None,
            &[],
        ));
    }

    #[test]
    fn runtime_set_advertises_unqualified_backend_contracts() {
        let runtime_set = RuntimeSet::new([(
            "in-memory",
            Arc::new(StubRuntimeBackend::with_support(
                RuntimeSupportProfile::new(
                    [ExecutionPlatform::Oci],
                    [IsolationMode::Sandboxed],
                    ["default", "oci-default"],
                    Vec::<String>::new(),
                ),
            )) as SharedRuntimeBackend,
        )])
        .expect("runtime set");
        let support = runtime_set.advertised_support();

        assert!(support.supports_requirements(
            ExecutionPlatform::Oci,
            IsolationMode::Sandboxed,
            None,
            &[],
        ));
        assert!(support.supports_requirements(
            ExecutionPlatform::Oci,
            IsolationMode::Sandboxed,
            Some("oci-default"),
            &[],
        ));
    }

    #[tokio::test]
    async fn runtime_set_selects_backend_by_execution_contract() {
        let runtime_set = RuntimeSet::new([
            (
                "oci-standard",
                Arc::new(StubRuntimeBackend::with_support(
                    RuntimeSupportProfile::from_exact_contracts(
                        [RuntimeSupportContract::new(
                            ExecutionPlatform::Oci,
                            IsolationMode::Standard,
                            None,
                        )],
                        Vec::<String>::new(),
                    ),
                )) as SharedRuntimeBackend,
            ),
            (
                "oci-sandboxed",
                Arc::new(StubRuntimeBackend::with_support(
                    RuntimeSupportProfile::from_exact_contracts(
                        [RuntimeSupportContract::new(
                            ExecutionPlatform::Oci,
                            IsolationMode::Sandboxed,
                            Some(SANDBOXED_OCI_PROFILE),
                        )],
                        Vec::<String>::new(),
                    ),
                )) as SharedRuntimeBackend,
            ),
        ])
        .expect("runtime set");

        let docker_runtime = runtime_set
            .create_instance(RuntimeCreateRequest {
                name: "oci".to_string(),
                image: "img".to_string().into(),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: IsolationMode::Standard,
                ..Default::default()
            })
            .await
            .expect("oci runtime");
        let sandboxed_runtime = runtime_set
            .create_instance(RuntimeCreateRequest {
                name: "sandboxed".to_string(),
                image: "img".to_string().into(),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: IsolationMode::Sandboxed,
                isolation_profile: Some(SANDBOXED_OCI_PROFILE.to_string()),
                ..Default::default()
            })
            .await
            .expect("sandboxed runtime");

        assert_eq!(docker_runtime.backend_kind, "oci-standard");
        assert_eq!(docker_runtime.handle, "oci-instance");
        assert_eq!(sandboxed_runtime.backend_kind, "oci-sandboxed");
        assert_eq!(sandboxed_runtime.handle, "sandboxed-instance");
    }

    /// Placement must not borrow OCI operations to satisfy a MicroVM contract.
    #[test]
    fn runtime_set_keeps_features_with_their_execution_contract() {
        let oci = RuntimeSupportProfile::from_exact_contracts(
            [RuntimeSupportContract::new(
                ExecutionPlatform::Oci,
                IsolationMode::Standard,
                None,
            )],
            ["exec"],
        );
        let microvm = RuntimeSupportProfile::from_exact_contracts(
            [RuntimeSupportContract::new(
                ExecutionPlatform::MicroVm,
                IsolationMode::Sandboxed,
                None,
            )],
            ["logs"],
        );
        let set = RuntimeSet::new([
            (
                "oci",
                Arc::new(StubRuntimeBackend::with_support(oci)) as SharedRuntimeBackend,
            ),
            (
                "microvm",
                Arc::new(StubRuntimeBackend::with_support(microvm)) as SharedRuntimeBackend,
            ),
        ])
        .unwrap();

        let support = set.advertised_support();

        assert!(support.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Sandboxed,
            None,
            &["logs".to_string()]
        ));
        assert!(!support.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Sandboxed,
            None,
            &["exec".to_string()]
        ));
    }

    /// Separate implementations of the same selectors cannot combine their partial feature sets.
    #[tokio::test]
    async fn runtime_set_uses_one_backend_for_image_pull_and_creation() {
        let selectors =
            RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Standard, None);
        let logs = Arc::new(StubRuntimeBackend::with_support(
            RuntimeSupportProfile::from_exact_contracts([selectors.clone()], ["logs"]),
        ));
        let exec = Arc::new(StubRuntimeBackend::with_support(
            RuntimeSupportProfile::from_exact_contracts([selectors.clone()], ["exec"]),
        ));
        let set = RuntimeSet::new([
            ("logs", logs.clone() as SharedRuntimeBackend),
            ("exec", exec.clone() as SharedRuntimeBackend),
        ])
        .unwrap();
        let requirements = selectors.with_features(["exec"]);

        assert!(!set.advertised_support().supports_requirements(
            ExecutionPlatform::Oci,
            IsolationMode::Standard,
            None,
            &["exec".to_string(), "logs".to_string()]
        ));
        set.pull_image("image", &requirements, None).await.unwrap();
        let runtime = set
            .create_instance(RuntimeCreateRequest {
                name: "needs-exec".to_string(),
                required_features: requirements.feature_flags,
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(runtime.backend_kind, "exec");
        assert!(logs.pulled.lock().await.is_empty());
        assert!(logs.created.lock().await.is_empty());
        assert_eq!(*exec.pulled.lock().await, ["image"]);
        assert_eq!(exec.created.lock().await.len(), 1);
    }
}
