use crate::agents::manager::{AgentController, Shutdown, SnapshotAccess};
use crate::agents::types::{
    AgentCheckpointPolicy, AgentDeploymentPolicy, AgentEventEntry, AgentEventKind,
    AgentRecordValue, AgentRunSpecValue, AgentRunStatus, AgentSessionSpecValue, AgentSessionStatus,
    AgentToolPolicy, AgentWorkspacePolicy,
};
use crate::topology::Topology;
use crate::workload::capnp_codec::{
    decode_admission_policy, decode_deployment_policy as read_deployment_policy, decode_env_vars,
    decode_network_requirements, decode_placement_policy, decode_secret_files, decode_secret_ref,
    decode_task_liveness_probe, decode_task_restart_policy, decode_volume_mounts,
    encode_admission_policy, encode_deployment_policy as write_deployment_policy, encode_env_vars,
    encode_placement_policy, encode_secret_files, encode_secret_ref, encode_task_liveness_probe,
    encode_task_restart_policy, encode_volume_mounts,
};
use crate::workload::execution::codec::{read_execution_platform, read_isolation_mode};
use crate::workload::types::ResolvedExecutionSpec;
use capnp::Error;
use mantissa_client::gpu::GpuRequest;
use mantissa_protocol::agents::{
    FilesystemLifetime, agent_event_entry, agent_record, agent_run_spec, agent_session_spec, agents,
};
use mantissa_store::codec::StoreValueCodec;
use std::io::Cursor;
use std::rc::Rc;
use uuid::Uuid;

/// RPC surface exposing first-class agent session submission and inspection.
#[derive(Clone)]
pub struct AgentsRpc {
    manager: AgentController,
    topology: Topology,
    snapshots: Option<SnapshotAccess>,
}

impl AgentsRpc {
    /// Builds one agents RPC capability from the controller and topology guard.
    pub fn new(manager: AgentController, topology: Topology) -> Self {
        Self {
            manager,
            topology,
            snapshots: None,
        }
    }

    /// Only the local admin socket can publish a disk or use one to start a child.
    pub(crate) fn with_snapshot_access(mut self, snapshots: SnapshotAccess) -> Self {
        self.snapshots = Some(snapshots);
        self
    }
}

impl agents::Server for AgentsRpc {
    /// Submits one durable agent session after validating cluster operation constraints.
    async fn submit(
        self: Rc<Self>,
        params: agents::SubmitParams,
        mut results: agents::SubmitResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("submit agent sessions")?;

        let request = params.get()?;
        let reader = request.get_session()?;
        let required_networks = decode_network_requirements(reader.get_required_networks()?)?;
        let session = read_session_template(reader)?;
        let run_id = optional_id(request.get_run_id()?)?;
        let keep_disk = reader.get_filesystem_lifetime()? == FilesystemLifetime::Session;

        // Hash the original request before image resolution or generated timestamps
        // can make an identical submission look different on retry.
        let mut canonical = capnp::message::Builder::new_default();
        canonical.set_root_canonical::<agents::submit_params::Owned>(request)?;
        let digest = blake3::hash(canonical.get_segments_for_output()[0]);
        let submission = self
            .manager
            .submit(
                session,
                run_id,
                keep_disk,
                self.snapshots.as_ref(),
                digest,
                required_networks,
            )
            .await
            .map_err(|error| Error::failed(error.to_string()))?;

        let mut result = results.get();
        result.set_session_id(submission.session_id.as_bytes());
        if let Some(id) = submission.run_id {
            result.set_run_id(id.as_bytes());
        }

        Ok(())
    }

    /// Export the requested save without changing the session or starting a run.
    async fn snapshot(
        self: Rc<Self>,
        params: agents::SnapshotParams,
        mut results: agents::SnapshotResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("publish agent snapshots")?;

        let request = params.get()?;
        let session_id = read_uuid(request.get_session_id()?)?;
        let saved_run_id = read_uuid(request.get_saved_run_id()?)?;
        let name = request.get_name()?.to_str()?;
        let published = self
            .manager
            .publish_snapshot(self.snapshots.as_ref(), session_id, saved_run_id, name)
            .await
            .map_err(|error| Error::failed(error.to_string()))?;

        let mut result = results.get();
        result.set_reference(published.reference);
        result.set_saved_run_id(saved_run_id.as_bytes());
        result.set_copies(published.copies);
        Ok(())
    }

    /// Lists every replicated first-class agent session.
    async fn list_sessions(
        self: Rc<Self>,
        _params: agents::ListSessionsParams,
        mut results: agents::ListSessionsResults,
    ) -> Result<(), Error> {
        let values = self
            .manager
            .list_sessions()
            .map_err(|error| Error::failed(error.to_string()))?;

        let mut list = results.get().init_sessions(values.len() as u32);
        for (index, value) in values.iter().enumerate() {
            write_agent_session_spec(list.reborrow().get(index as u32), value)?;
        }
        Ok(())
    }

    /// Lists replicated runs, optionally filtered by one owning session identifier.
    async fn list_runs(
        self: Rc<Self>,
        params: agents::ListRunsParams,
        mut results: agents::ListRunsResults,
    ) -> Result<(), Error> {
        let reader = params.get()?;
        let session_id = optional_id(reader.get_session_id()?)?;
        let values = self
            .manager
            .list_runs(session_id)
            .map_err(|error| Error::failed(error.to_string()))?;

        let mut list = results.get().init_runs(values.len() as u32);
        for (index, value) in values.iter().enumerate() {
            write_agent_run_spec(list.reborrow().get(index as u32), value)?;
        }
        Ok(())
    }

    /// Queues one user input on an existing session when no active run is currently executing.
    async fn submit_input(
        self: Rc<Self>,
        params: agents::SubmitInputParams,
        mut results: agents::SubmitInputResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("submit agent input")?;

        let reader = params.get()?;
        let session_id = read_uuid(reader.get_session_id()?)?;
        let input = reader.get_input()?.to_str()?.to_string();
        let run_id = read_uuid(reader.get_run_id()?)?;
        self.manager
            .submit_input(session_id, run_id, reader.get_expected_version(), input)
            .await
            .map_err(|error| Error::failed(error.to_string()))?;
        results.get().set_run_id(run_id.as_bytes());

        Ok(())
    }

    /// Limit each wait poll to the requested turn, even after later inputs arrive.
    async fn inspect(
        self: Rc<Self>,
        params: agents::InspectParams,
        mut results: agents::InspectResults,
    ) -> Result<(), Error> {
        let reader = params.get()?;
        let session_id = read_uuid(reader.get_session_id()?)?;
        let (session, runs) = self
            .manager
            .inspect_session(
                session_id,
                reader.get_inspection()?,
                optional_id(reader.get_run_id()?)?,
            )
            .map_err(|error| Error::failed(error.to_string()))?;

        let mut builder = results.get();
        write_agent_session_spec(builder.reborrow().init_session(), &session)?;
        let mut list = builder.init_runs(runs.len() as u32);
        for (index, run) in runs.iter().enumerate() {
            write_agent_run_spec(list.reborrow().get(index as u32), run)?;
        }
        Ok(())
    }

    /// Requests cancellation for one queued or active agent run and returns the updated session.
    async fn cancel(
        self: Rc<Self>,
        params: agents::CancelParams,
        mut results: agents::CancelResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("cancel agent sessions")?;

        let reader = params.get()?;
        let session_id = read_uuid(reader.get_session_id()?)?;
        let session = self
            .manager
            .request_shutdown(
                session_id,
                optional_id(reader.get_expected_run_id()?)?,
                Shutdown::Cancel,
            )
            .await
            .map_err(|error| Error::failed(error.to_string()))?;
        write_agent_session_spec(results.get().init_session(), &session)?;
        Ok(())
    }

    /// Closes one agent session and returns the updated session snapshot.
    async fn close(
        self: Rc<Self>,
        params: agents::CloseParams,
        mut results: agents::CloseResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("close agent sessions")?;

        let reader = params.get()?;
        let session_id = read_uuid(reader.get_session_id()?)?;
        let session = self
            .manager
            .request_shutdown(
                session_id,
                optional_id(reader.get_expected_run_id()?)?,
                Shutdown::Close,
            )
            .await
            .map_err(|error| Error::failed(error.to_string()))?;
        write_agent_session_spec(results.get().init_session(), &session)?;
        Ok(())
    }

    /// Deletes one closed agent session and returns the removed session snapshot.
    async fn delete(
        self: Rc<Self>,
        params: agents::DeleteParams,
        mut results: agents::DeleteResults,
    ) -> Result<(), Error> {
        self.topology
            .ensure_no_active_cluster_operation("delete agent sessions")?;

        let reader = params.get()?;
        let session_id = read_uuid(reader.get_session_id()?)?;
        let session = self
            .manager
            .delete_session(session_id)
            .await
            .map_err(|error| Error::failed(error.to_string()))?;
        write_agent_session_spec(results.get().init_session(), &session)?;
        Ok(())
    }
}

impl StoreValueCodec for AgentRecordValue {
    /// Store the full record for MST sync. Gossip only carries the origin of a change.
    fn encode_store_value(&self) -> mantissa_store::Result<Vec<u8>> {
        let mut message = capnp::message::Builder::new_default();
        let record = message.init_root::<agent_record::Builder<'_>>();
        match self {
            Self::Session(session) => write_agent_session_spec(record.init_session(), session),
            Self::Run(run) => write_agent_run_spec(record.init_run(), run),
        }
        .map_err(agent_store_codec_error)?;

        Ok(capnp::serialize::write_message_to_words(&message))
    }

    /// Restore the complete record so a peer can resume reconciliation after sync.
    fn decode_store_value(bytes: &[u8]) -> mantissa_store::Result<Self> {
        let reader = capnp::serialize::read_message(Cursor::new(bytes), Default::default())
            .map_err(agent_store_codec_error)?;
        let record = reader
            .get_root::<agent_record::Reader<'_>>()
            .map_err(agent_store_codec_error)?;

        match record.which().map_err(agent_store_codec_error)? {
            agent_record::Session(value) => value
                .and_then(read_agent_session_spec)
                .map(|session| Self::Session(Box::new(session))),
            agent_record::Run(value) => value
                .and_then(read_agent_run_spec)
                .map(|run| Self::Run(Box::new(run))),
        }
        .map_err(agent_store_codec_error)
    }
}

/// Converts agent store-codec errors into the CRDT store error type.
fn agent_store_codec_error<E: std::fmt::Display>(error: E) -> Box<mantissa_store::error::Error> {
    Box::new(mantissa_store::error::Error::Other(format!(
        "agent store codec error: {error}"
    )))
}

/// Encodes one durable agent session into the agents RPC wire payload.
pub fn write_agent_session_spec(
    mut builder: agent_session_spec::Builder<'_>,
    value: &AgentSessionSpecValue,
) -> Result<(), Error> {
    builder.set_id(value.id.as_bytes());
    builder.set_name(&value.name);
    write_session_execution(builder.reborrow(), &value.execution);
    builder.set_execution_platform(value.execution_platform.as_str());
    builder.set_isolation_mode(value.isolation_mode.as_str());
    builder.set_isolation_profile(value.isolation_profile.as_deref().unwrap_or(""));
    builder.set_created_at(&value.created_at);
    builder.set_updated_at(&value.updated_at);
    builder.set_phase_version(value.phase_version);
    builder.set_status(agent_session_status_to_proto(value.status));
    builder.set_event_sequence(value.event_sequence);
    builder.set_submission_digest(&value.submission_digest);
    builder.set_delete_requested(value.delete_requested);
    if let Some(bound_node_id) = value.bound_node_id {
        builder.set_filesystem_lifetime(FilesystemLifetime::Session);
        builder.set_bound_node_id(bound_node_id.as_bytes());
    }
    if let Some(saved) = value.saved_run_id {
        builder.set_saved_run_id(saved.as_bytes());
    }

    let mut discard = builder
        .reborrow()
        .init_discard_run_ids(value.discard_run_ids.len() as u32);
    for (index, id) in value.discard_run_ids.iter().enumerate() {
        discard.set(index as u32, id.as_bytes());
    }

    builder.set_status_detail(value.status_detail.as_deref().unwrap_or(""));
    match value.active_run_id {
        Some(run_id) => builder.set_active_run_id(run_id.as_bytes()),
        None => builder.set_active_run_id(&[]),
    }
    match value.last_run_id {
        Some(run_id) => builder.set_last_run_id(run_id.as_bytes()),
        None => builder.set_last_run_id(&[]),
    }
    builder.set_pending_input(value.pending_input.as_deref().unwrap_or(""));
    write_workspace_policy(builder.reborrow().init_workspace(), &value.workspace)?;
    write_tool_policy(builder.reborrow().init_tools(), &value.tools);
    write_checkpoint_policy(builder.reborrow().init_checkpoint(), &value.checkpoint)?;
    write_interaction_policy(builder.reborrow().init_interaction(), &value.interaction);
    write_deployment_policy(
        builder.reborrow().init_deployment_policy(),
        &value.deployment_policy,
    );
    encode_admission_policy(
        builder.reborrow().init_admission_policy(),
        &value.admission_policy,
    );

    let mut events = builder.reborrow().init_events(value.events.len() as u32);
    for (index, entry) in value.events.iter().enumerate() {
        write_agent_event_entry(events.reborrow().get(index as u32), entry);
    }

    Ok(())
}

/// Read only submission fields. A caller cannot supply controller state,
/// including the node binding, restore source or list of disks to discard.
fn read_session_template(
    reader: agent_session_spec::Reader<'_>,
) -> Result<AgentSessionSpecValue, Error> {
    let execution = read_session_execution(reader.reborrow())?;
    let mut value = AgentSessionSpecValue::new(
        read_uuid(reader.get_id()?)?,
        reader.get_name()?.to_str()?.to_string(),
        execution,
        read_execution_platform(reader.get_execution_platform()?)?,
        read_isolation_mode(reader.get_isolation_mode()?)?,
        normalize_text(reader.get_isolation_profile()?),
        read_workspace_policy(reader.get_workspace()?)?,
        read_tool_policy(reader.get_tools()?)?,
        read_checkpoint_policy(reader.get_checkpoint()?)?,
        read_interaction_policy(reader.get_interaction()?)?,
        normalize_text(reader.get_pending_input()?),
    );
    value.deployment_policy = if reader.has_deployment_policy() {
        read_deployment_policy(reader.get_deployment_policy()?)
    } else {
        AgentDeploymentPolicy::default()
    };
    value.admission_policy = if reader.has_admission_policy() {
        decode_admission_policy(reader.get_admission_policy()?)?
    } else {
        Default::default()
    };

    Ok(value)
}

/// Restore controller-owned fields only when decoding a durable record.
pub fn read_agent_session_spec(
    reader: agent_session_spec::Reader<'_>,
) -> Result<AgentSessionSpecValue, Error> {
    let mut value = read_session_template(reader)?;
    value.created_at = normalize_text(reader.get_created_at()?)
        .unwrap_or_else(crate::agents::types::current_timestamp);
    value.updated_at =
        normalize_text(reader.get_updated_at()?).unwrap_or_else(|| value.created_at.clone());
    value.phase_version = reader.get_phase_version();
    value.status = proto_to_agent_session_status(reader.get_status()?);
    value.status_detail = normalize_text(reader.get_status_detail()?);
    value.active_run_id = optional_id(reader.get_active_run_id()?)?;
    value.last_run_id = optional_id(reader.get_last_run_id()?)?;
    value.events = read_agent_events(reader.get_events()?)?;
    value.event_sequence = reader.get_event_sequence();
    value.bound_node_id = optional_id(reader.get_bound_node_id()?)?;
    value.saved_run_id = optional_id(reader.get_saved_run_id()?)?;
    value.submission_digest = reader.get_submission_digest()?.to_vec();
    value.discard_run_ids = read_uuid_list(reader.get_discard_run_ids()?)?;
    value.delete_requested = reader.get_delete_requested();
    Ok(value)
}

/// Encodes one durable agent run into the agents RPC wire payload.
pub fn write_agent_run_spec(
    mut builder: agent_run_spec::Builder<'_>,
    value: &AgentRunSpecValue,
) -> Result<(), Error> {
    builder.set_id(value.id.as_bytes());
    builder.set_session_id(value.session_id.as_bytes());
    builder.set_session_name(&value.session_name);
    builder.set_cancel_requested(value.cancel_requested);
    builder.set_task_epoch(value.task_epoch);
    builder.set_launch_attempt(value.launch_attempt);
    if let Some(bound_node_id) = value.bound_node_id {
        builder.set_bound_node_id(bound_node_id.as_bytes());
    }
    if let Some(source) = value.restore_run_id {
        builder.set_restore_run_id(source.as_bytes());
    }

    write_run_execution(builder.reborrow(), &value.execution);
    builder.set_execution_platform(value.execution_platform.as_str());
    builder.set_isolation_mode(value.isolation_mode.as_str());
    builder.set_isolation_profile(value.isolation_profile.as_deref().unwrap_or(""));
    builder.set_created_at(&value.created_at);
    builder.set_updated_at(&value.updated_at);
    builder.set_phase_version(value.phase_version);
    builder.set_status(agent_run_status_to_proto(value.status));
    builder.set_status_detail(value.status_detail.as_deref().unwrap_or(""));
    match value.workload_id {
        Some(workload_id) => builder.set_workload_id(workload_id.as_bytes()),
        None => builder.set_workload_id(&[]),
    }
    builder.set_prompt(value.prompt.as_deref().unwrap_or(""));
    builder.set_has_exit_code(value.exit_code.is_some());
    builder.set_exit_code(value.exit_code.unwrap_or_default());
    builder.set_started_at(value.started_at.as_deref().unwrap_or(""));
    builder.set_finished_at(value.finished_at.as_deref().unwrap_or(""));
    write_deployment_policy(
        builder.reborrow().init_deployment_policy(),
        &value.deployment_policy,
    );
    encode_admission_policy(
        builder.reborrow().init_admission_policy(),
        &value.admission_policy,
    );
    Ok(())
}

/// Decodes one durable agent run from the agents RPC wire payload.
pub fn read_agent_run_spec(reader: agent_run_spec::Reader<'_>) -> Result<AgentRunSpecValue, Error> {
    let mut value = AgentRunSpecValue::new(
        read_uuid(reader.get_id()?)?,
        read_uuid(reader.get_session_id()?)?,
        reader.get_session_name()?.to_str()?.to_string(),
        read_run_execution(reader.reborrow())?,
        read_execution_platform(reader.get_execution_platform()?)?,
        read_isolation_mode(reader.get_isolation_mode()?)?,
        normalize_text(reader.get_isolation_profile()?),
        normalize_text(reader.get_prompt()?),
    );
    value.created_at = normalize_text(reader.get_created_at()?)
        .unwrap_or_else(crate::agents::types::current_timestamp);
    value.updated_at =
        normalize_text(reader.get_updated_at()?).unwrap_or_else(|| value.created_at.clone());
    value.phase_version = reader.get_phase_version();
    value.status = proto_to_agent_run_status(reader.get_status()?);
    value.status_detail = normalize_text(reader.get_status_detail()?);
    value.workload_id = optional_id(reader.get_workload_id()?)?;
    value.bound_node_id = optional_id(reader.get_bound_node_id()?)?;
    value.restore_run_id = optional_id(reader.get_restore_run_id()?)?;
    value.cancel_requested = reader.get_cancel_requested();
    value.task_epoch = reader.get_task_epoch();
    value.launch_attempt = reader.get_launch_attempt();
    value.prompt = normalize_text(reader.get_prompt()?);
    value.exit_code = reader.get_has_exit_code().then_some(reader.get_exit_code());
    value.started_at = normalize_text(reader.get_started_at()?);
    value.finished_at = normalize_text(reader.get_finished_at()?);
    value.deployment_policy = if reader.has_deployment_policy() {
        read_deployment_policy(reader.get_deployment_policy()?)
    } else {
        AgentDeploymentPolicy::default()
    };
    value.admission_policy = if reader.has_admission_policy() {
        decode_admission_policy(reader.get_admission_policy()?)?
    } else {
        Default::default()
    };
    Ok(value)
}

/// Saves the session template so later agent runs inherit its artifact choices and policy.
fn write_session_execution(
    mut builder: agent_session_spec::Builder<'_>,
    execution: &ResolvedExecutionSpec,
) {
    builder.set_image(&execution.image);
    crate::workload::execution::codec::write_metadata(
        execution.resolved_execution.as_ref(),
        execution.sandbox_policy.as_ref(),
        None,
        builder.reborrow().init_execution_metadata(),
    );
    let mut command = builder
        .reborrow()
        .init_command(execution.command.len() as u32);
    for (index, arg) in execution.command.iter().enumerate() {
        command.set(index as u32, arg);
    }
    builder.set_tty(execution.tty);
    builder.set_cpu_millis(execution.cpu_millis);
    builder.set_memory_bytes(execution.memory_bytes);
    execution.gpu.write(|| builder.reborrow().init_gpu());

    if let Some(policy) = execution.restart_policy.as_ref() {
        encode_task_restart_policy(builder.reborrow().init_restart_policy(), policy);
    }

    let mut env = builder.reborrow().init_env(execution.env.len() as u32);
    encode_env_vars(&mut env, &execution.env);

    let mut secret_files = builder
        .reborrow()
        .init_secret_files(execution.secret_files.len() as u32);
    encode_secret_files(&mut secret_files, &execution.secret_files);
    if let Some(auth) = &execution.registry_auth {
        encode_secret_ref(builder.reborrow().init_registry_auth(), auth);
    }

    let mut volumes = builder
        .reborrow()
        .init_volumes(execution.volumes.len() as u32);
    encode_volume_mounts(&mut volumes, &execution.volumes);

    let mut networks = builder
        .reborrow()
        .init_networks(execution.networks.len() as u32);
    for (index, network_id) in execution.networks.iter().enumerate() {
        networks.set(index as u32, network_id.as_bytes());
    }

    builder.set_termination_grace_period_secs(
        execution.termination_grace_period_secs.unwrap_or_default(),
    );
    let pre_stop = execution.pre_stop_command.as_deref().unwrap_or(&[]);
    let mut pre_stop_builder = builder
        .reborrow()
        .init_pre_stop_command(pre_stop.len() as u32);
    for (index, arg) in pre_stop.iter().enumerate() {
        pre_stop_builder.set(index as u32, arg);
    }

    if let Some(liveness) = execution.liveness.as_ref() {
        encode_task_liveness_probe(builder.reborrow().init_liveness(), liveness);
    }
    encode_placement_policy(builder.reborrow().init_placement(), &execution.placement);
}

/// Restores the shared execution template when reading a saved or submitted agent session.
fn read_session_execution(
    reader: agent_session_spec::Reader<'_>,
) -> Result<ResolvedExecutionSpec, Error> {
    let execution_metadata =
        crate::workload::execution::codec::read_metadata(reader.get_execution_metadata()?)?;

    Ok(ResolvedExecutionSpec {
        resolved_execution: execution_metadata.resolved_execution,
        sandbox_policy: execution_metadata.sandbox_policy,
        image: reader.get_image()?.to_str()?.to_string(),
        command: read_text_list(reader.get_command()?),
        tty: reader.get_tty(),
        cpu_millis: reader.get_cpu_millis(),
        memory_bytes: reader.get_memory_bytes(),
        gpu: GpuRequest::read(reader.get_gpu()?)?,
        restart_policy: if reader.has_restart_policy() {
            Some(decode_task_restart_policy(reader.get_restart_policy()?)?)
        } else {
            None
        },
        termination_grace_period_secs: match reader.get_termination_grace_period_secs() {
            0 => None,
            value => Some(value),
        },
        pre_stop_command: read_optional_text_list(reader.get_pre_stop_command()?),
        liveness: if reader.has_liveness() {
            Some(decode_task_liveness_probe(reader.get_liveness()?)?)
        } else {
            None
        },
        env: decode_env_vars(reader.get_env()?)?,
        registry_auth: if reader.has_registry_auth() {
            Some(decode_secret_ref(reader.get_registry_auth()?)?)
        } else {
            None
        },
        secret_files: decode_secret_files(reader.get_secret_files()?)?,
        volumes: decode_volume_mounts(reader.get_volumes()?)?,
        networks: read_uuid_list(reader.get_networks()?)?,
        ports: Vec::new(),
        placement: decode_placement_policy(reader.get_placement()?)?,
    })
}

/// Preserves the accepted session execution choices when encoding an agent run.
fn write_run_execution(
    mut builder: agent_run_spec::Builder<'_>,
    execution: &ResolvedExecutionSpec,
) {
    builder.set_image(&execution.image);
    crate::workload::execution::codec::write_metadata(
        execution.resolved_execution.as_ref(),
        execution.sandbox_policy.as_ref(),
        None,
        builder.reborrow().init_execution_metadata(),
    );
    let mut command = builder
        .reborrow()
        .init_command(execution.command.len() as u32);
    for (index, arg) in execution.command.iter().enumerate() {
        command.set(index as u32, arg);
    }
    builder.set_tty(execution.tty);
    builder.set_cpu_millis(execution.cpu_millis);
    builder.set_memory_bytes(execution.memory_bytes);
    execution.gpu.write(|| builder.reborrow().init_gpu());

    if let Some(policy) = execution.restart_policy.as_ref() {
        encode_task_restart_policy(builder.reborrow().init_restart_policy(), policy);
    }

    let mut env = builder.reborrow().init_env(execution.env.len() as u32);
    encode_env_vars(&mut env, &execution.env);

    let mut secret_files = builder
        .reborrow()
        .init_secret_files(execution.secret_files.len() as u32);
    encode_secret_files(&mut secret_files, &execution.secret_files);
    if let Some(auth) = &execution.registry_auth {
        encode_secret_ref(builder.reborrow().init_registry_auth(), auth);
    }

    let mut volumes = builder
        .reborrow()
        .init_volumes(execution.volumes.len() as u32);
    encode_volume_mounts(&mut volumes, &execution.volumes);

    let mut networks = builder
        .reborrow()
        .init_networks(execution.networks.len() as u32);
    for (index, network_id) in execution.networks.iter().enumerate() {
        networks.set(index as u32, network_id.as_bytes());
    }

    builder.set_termination_grace_period_secs(
        execution.termination_grace_period_secs.unwrap_or_default(),
    );
    let pre_stop = execution.pre_stop_command.as_deref().unwrap_or(&[]);
    let mut pre_stop_builder = builder
        .reborrow()
        .init_pre_stop_command(pre_stop.len() as u32);
    for (index, arg) in pre_stop.iter().enumerate() {
        pre_stop_builder.set(index as u32, arg);
    }

    if let Some(liveness) = execution.liveness.as_ref() {
        encode_task_liveness_probe(builder.reborrow().init_liveness(), liveness);
    }
    encode_placement_policy(builder.reborrow().init_placement(), &execution.placement);
}

/// Restores run execution choices without resolving new image tags on a retry.
fn read_run_execution(reader: agent_run_spec::Reader<'_>) -> Result<ResolvedExecutionSpec, Error> {
    let execution_metadata =
        crate::workload::execution::codec::read_metadata(reader.get_execution_metadata()?)?;

    Ok(ResolvedExecutionSpec {
        resolved_execution: execution_metadata.resolved_execution,
        sandbox_policy: execution_metadata.sandbox_policy,
        image: reader.get_image()?.to_str()?.to_string(),
        command: read_text_list(reader.get_command()?),
        tty: reader.get_tty(),
        cpu_millis: reader.get_cpu_millis(),
        memory_bytes: reader.get_memory_bytes(),
        gpu: GpuRequest::read(reader.get_gpu()?)?,
        restart_policy: if reader.has_restart_policy() {
            Some(decode_task_restart_policy(reader.get_restart_policy()?)?)
        } else {
            None
        },
        termination_grace_period_secs: match reader.get_termination_grace_period_secs() {
            0 => None,
            value => Some(value),
        },
        pre_stop_command: read_optional_text_list(reader.get_pre_stop_command()?),
        liveness: if reader.has_liveness() {
            Some(decode_task_liveness_probe(reader.get_liveness()?)?)
        } else {
            None
        },
        env: decode_env_vars(reader.get_env()?)?,
        registry_auth: if reader.has_registry_auth() {
            Some(decode_secret_ref(reader.get_registry_auth()?)?)
        } else {
            None
        },
        secret_files: decode_secret_files(reader.get_secret_files()?)?,
        volumes: decode_volume_mounts(reader.get_volumes()?)?,
        networks: read_uuid_list(reader.get_networks()?)?,
        ports: Vec::new(),
        placement: decode_placement_policy(reader.get_placement()?)?,
    })
}

fn read_text_list(list: capnp::text_list::Reader<'_>) -> Vec<String> {
    let mut values = Vec::with_capacity(list.len() as usize);
    for value in list.iter() {
        let Ok(value) = value else {
            continue;
        };
        let Ok(text) = value.to_str() else {
            continue;
        };
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            values.push(trimmed.to_string());
        }
    }
    values
}

fn read_optional_text_list(list: capnp::text_list::Reader<'_>) -> Option<Vec<String>> {
    let values = read_text_list(list);
    (!values.is_empty()).then_some(values)
}

fn read_uuid_list(list: capnp::data_list::Reader<'_>) -> Result<Vec<Uuid>, Error> {
    let mut values = Vec::with_capacity(list.len() as usize);
    for entry in list.iter() {
        values.push(read_uuid(entry?)?);
    }
    Ok(values)
}

fn write_workspace_policy(
    mut builder: mantissa_protocol::agents::agent_workspace_policy::Builder<'_>,
    value: &AgentWorkspacePolicy,
) -> Result<(), Error> {
    write_optional_mount(builder.reborrow().init_mount(), value.mount.as_ref());
    builder.set_working_directory(value.working_directory.as_deref().unwrap_or(""));
    builder.set_persistent(value.persistent);
    Ok(())
}

fn read_workspace_policy(
    reader: mantissa_protocol::agents::agent_workspace_policy::Reader<'_>,
) -> Result<AgentWorkspacePolicy, Error> {
    Ok(AgentWorkspacePolicy {
        mount: read_optional_mount(reader.get_mount()?)?,
        working_directory: normalize_text(reader.get_working_directory()?),
        persistent: reader.get_persistent(),
    })
}

fn write_tool_policy(
    mut builder: mantissa_protocol::agents::agent_tool_policy::Builder<'_>,
    value: &AgentToolPolicy,
) {
    let mut tools = builder
        .reborrow()
        .init_allowed_tools(value.allowed_tools.len() as u32);
    for (index, tool) in value.allowed_tools.iter().enumerate() {
        tools.set(index as u32, tool);
    }
    builder.set_allow_network(value.allow_network);
    builder.set_allow_pty(value.allow_pty);
    builder.set_allow_write(value.allow_write);
}

fn read_tool_policy(
    reader: mantissa_protocol::agents::agent_tool_policy::Reader<'_>,
) -> Result<AgentToolPolicy, Error> {
    let mut allowed_tools = Vec::new();
    for tool in reader.get_allowed_tools()?.iter() {
        allowed_tools.push(tool?.to_str()?.to_string());
    }
    Ok(AgentToolPolicy {
        allowed_tools,
        allow_network: reader.get_allow_network(),
        allow_pty: reader.get_allow_pty(),
        allow_write: reader.get_allow_write(),
    })
}

fn write_checkpoint_policy(
    mut builder: mantissa_protocol::agents::agent_checkpoint_policy::Builder<'_>,
    value: &AgentCheckpointPolicy,
) -> Result<(), Error> {
    builder.set_enabled(value.enabled);
    builder.set_interval_secs(value.interval_secs.unwrap_or_default());
    write_optional_mount(builder.reborrow().init_mount(), value.mount.as_ref());
    Ok(())
}

fn read_checkpoint_policy(
    reader: mantissa_protocol::agents::agent_checkpoint_policy::Reader<'_>,
) -> Result<AgentCheckpointPolicy, Error> {
    Ok(AgentCheckpointPolicy {
        enabled: reader.get_enabled(),
        interval_secs: match reader.get_interval_secs() {
            0 => None,
            value => Some(value),
        },
        mount: read_optional_mount(reader.get_mount()?)?,
    })
}

fn write_interaction_policy(
    mut builder: mantissa_protocol::agents::agent_interaction_policy::Builder<'_>,
    value: &crate::agents::types::AgentInteractionPolicy,
) {
    builder.set_require_user_input_between_runs(value.require_user_input_between_runs);
    builder.set_max_turns_per_run(value.max_turns_per_run);
    builder.set_idle_timeout_secs(value.idle_timeout_secs.unwrap_or_default());
}

fn read_interaction_policy(
    reader: mantissa_protocol::agents::agent_interaction_policy::Reader<'_>,
) -> Result<crate::agents::types::AgentInteractionPolicy, Error> {
    Ok(crate::agents::types::AgentInteractionPolicy {
        require_user_input_between_runs: reader.get_require_user_input_between_runs(),
        max_turns_per_run: reader.get_max_turns_per_run(),
        idle_timeout_secs: match reader.get_idle_timeout_secs() {
            0 => None,
            value => Some(value),
        },
    })
}

fn write_agent_event_entry(mut builder: agent_event_entry::Builder<'_>, value: &AgentEventEntry) {
    builder.set_sequence(value.sequence);
    builder.set_created_at(&value.created_at);
    builder.set_kind(agent_event_kind_to_proto(value.kind));
    match value.run_id {
        Some(run_id) => builder.set_run_id(run_id.as_bytes()),
        None => builder.set_run_id(&[]),
    }
    builder.set_message(value.message.as_deref().unwrap_or(""));
    builder.set_tool_name(value.tool_name.as_deref().unwrap_or(""));
}

fn read_agent_events(
    list: capnp::struct_list::Reader<agent_event_entry::Owned>,
) -> Result<Vec<AgentEventEntry>, Error> {
    let mut values = Vec::with_capacity(list.len() as usize);
    for entry in list.iter() {
        values.push(AgentEventEntry {
            sequence: entry.get_sequence(),
            created_at: entry.get_created_at()?.to_str()?.to_string(),
            kind: proto_to_agent_event_kind(entry.get_kind()?),
            run_id: optional_id(entry.get_run_id()?)?,
            message: normalize_text(entry.get_message()?),
            tool_name: normalize_text(entry.get_tool_name()?),
        });
    }
    Ok(values)
}

fn write_optional_mount(
    mut builder: mantissa_protocol::workload::volume_mount::Builder<'_>,
    mount: Option<&crate::workload::model::WorkloadVolumeMount>,
) {
    if let Some(mount) = mount {
        builder.set_volume_id(mount.volume_id.as_bytes());
        builder.set_volume_name(&mount.volume_name);
        builder.set_target(&mount.target);
        builder.set_read_only(mount.read_only);
    } else {
        builder.set_volume_id(&[]);
        builder.set_volume_name("");
        builder.set_target("");
        builder.set_read_only(false);
    }
}

fn read_optional_mount(
    reader: mantissa_protocol::workload::volume_mount::Reader<'_>,
) -> Result<Option<crate::workload::model::WorkloadVolumeMount>, Error> {
    let data = reader.get_volume_id()?;
    if data.is_empty() {
        return Ok(None);
    }
    if data.len() != 16 {
        return Err(Error::failed("invalid volume id length".to_string()));
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(data);
    Ok(Some(crate::workload::model::WorkloadVolumeMount {
        volume_id: Uuid::from_bytes(bytes),
        volume_name: reader.get_volume_name()?.to_str()?.to_string(),
        target: reader.get_target()?.to_str()?.to_string(),
        read_only: reader.get_read_only(),
    }))
}

fn agent_session_status_to_proto(
    status: AgentSessionStatus,
) -> mantissa_protocol::agents::AgentSessionStatus {
    match status {
        AgentSessionStatus::WaitingInput => {
            mantissa_protocol::agents::AgentSessionStatus::WaitingInput
        }
        AgentSessionStatus::Queued => mantissa_protocol::agents::AgentSessionStatus::Queued,
        AgentSessionStatus::Running => mantissa_protocol::agents::AgentSessionStatus::Running,
        AgentSessionStatus::Failed => mantissa_protocol::agents::AgentSessionStatus::Failed,
        AgentSessionStatus::Closing => mantissa_protocol::agents::AgentSessionStatus::Closing,
        AgentSessionStatus::Closed => mantissa_protocol::agents::AgentSessionStatus::Closed,
    }
}

fn proto_to_agent_session_status(
    status: mantissa_protocol::agents::AgentSessionStatus,
) -> AgentSessionStatus {
    match status {
        mantissa_protocol::agents::AgentSessionStatus::WaitingInput => {
            AgentSessionStatus::WaitingInput
        }
        mantissa_protocol::agents::AgentSessionStatus::Queued => AgentSessionStatus::Queued,
        mantissa_protocol::agents::AgentSessionStatus::Running => AgentSessionStatus::Running,
        mantissa_protocol::agents::AgentSessionStatus::Failed => AgentSessionStatus::Failed,
        mantissa_protocol::agents::AgentSessionStatus::Closing => AgentSessionStatus::Closing,
        mantissa_protocol::agents::AgentSessionStatus::Closed => AgentSessionStatus::Closed,
    }
}

fn agent_run_status_to_proto(status: AgentRunStatus) -> mantissa_protocol::agents::AgentRunStatus {
    match status {
        AgentRunStatus::Pending => mantissa_protocol::agents::AgentRunStatus::Pending,
        AgentRunStatus::Running => mantissa_protocol::agents::AgentRunStatus::Running,
        AgentRunStatus::Saving => mantissa_protocol::agents::AgentRunStatus::Saving,
        AgentRunStatus::Succeeded => mantissa_protocol::agents::AgentRunStatus::Succeeded,
        AgentRunStatus::Failed => mantissa_protocol::agents::AgentRunStatus::Failed,
        AgentRunStatus::Cancelled => mantissa_protocol::agents::AgentRunStatus::Cancelled,
    }
}

fn proto_to_agent_run_status(status: mantissa_protocol::agents::AgentRunStatus) -> AgentRunStatus {
    match status {
        mantissa_protocol::agents::AgentRunStatus::Pending => AgentRunStatus::Pending,
        mantissa_protocol::agents::AgentRunStatus::Running => AgentRunStatus::Running,
        mantissa_protocol::agents::AgentRunStatus::Saving => AgentRunStatus::Saving,
        mantissa_protocol::agents::AgentRunStatus::Succeeded => AgentRunStatus::Succeeded,
        mantissa_protocol::agents::AgentRunStatus::Failed => AgentRunStatus::Failed,
        mantissa_protocol::agents::AgentRunStatus::Cancelled => AgentRunStatus::Cancelled,
    }
}

fn agent_event_kind_to_proto(kind: AgentEventKind) -> mantissa_protocol::agents::AgentEventKind {
    match kind {
        AgentEventKind::UserInput => mantissa_protocol::agents::AgentEventKind::UserInput,
        AgentEventKind::NeedInput => mantissa_protocol::agents::AgentEventKind::NeedInput,
        AgentEventKind::RunQueued => mantissa_protocol::agents::AgentEventKind::RunQueued,
        AgentEventKind::RunStarted => mantissa_protocol::agents::AgentEventKind::RunStarted,
        AgentEventKind::RunCompleted => mantissa_protocol::agents::AgentEventKind::RunCompleted,
        AgentEventKind::RunFailed => mantissa_protocol::agents::AgentEventKind::RunFailed,
        AgentEventKind::RunCancelled => mantissa_protocol::agents::AgentEventKind::RunCancelled,
        AgentEventKind::ToolCall => mantissa_protocol::agents::AgentEventKind::ToolCall,
        AgentEventKind::ToolResult => mantissa_protocol::agents::AgentEventKind::ToolResult,
        AgentEventKind::CheckpointSaved => {
            mantissa_protocol::agents::AgentEventKind::CheckpointSaved
        }
        AgentEventKind::SessionOpened => mantissa_protocol::agents::AgentEventKind::SessionOpened,
        AgentEventKind::SessionClosed => mantissa_protocol::agents::AgentEventKind::SessionClosed,
    }
}

fn proto_to_agent_event_kind(kind: mantissa_protocol::agents::AgentEventKind) -> AgentEventKind {
    match kind {
        mantissa_protocol::agents::AgentEventKind::UserInput => AgentEventKind::UserInput,
        mantissa_protocol::agents::AgentEventKind::NeedInput => AgentEventKind::NeedInput,
        mantissa_protocol::agents::AgentEventKind::RunQueued => AgentEventKind::RunQueued,
        mantissa_protocol::agents::AgentEventKind::RunStarted => AgentEventKind::RunStarted,
        mantissa_protocol::agents::AgentEventKind::RunCompleted => AgentEventKind::RunCompleted,
        mantissa_protocol::agents::AgentEventKind::RunFailed => AgentEventKind::RunFailed,
        mantissa_protocol::agents::AgentEventKind::RunCancelled => AgentEventKind::RunCancelled,
        mantissa_protocol::agents::AgentEventKind::ToolCall => AgentEventKind::ToolCall,
        mantissa_protocol::agents::AgentEventKind::ToolResult => AgentEventKind::ToolResult,
        mantissa_protocol::agents::AgentEventKind::CheckpointSaved => {
            AgentEventKind::CheckpointSaved
        }
        mantissa_protocol::agents::AgentEventKind::SessionOpened => AgentEventKind::SessionOpened,
        mantissa_protocol::agents::AgentEventKind::SessionClosed => AgentEventKind::SessionClosed,
    }
}

fn read_uuid(data: &[u8]) -> Result<Uuid, Error> {
    if data.len() != 16 {
        return Err(Error::failed("invalid uuid length".to_string()));
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(data);
    Ok(Uuid::from_bytes(bytes))
}

/// Treat only an empty field as absent. A malformed restore source must never
/// fall back to a fresh filesystem.
fn optional_id(data: &[u8]) -> Result<Option<Uuid>, Error> {
    (!data.is_empty()).then(|| read_uuid(data)).transpose()
}

fn normalize_text(reader: capnp::text::Reader<'_>) -> Option<String> {
    let value = reader.to_str().ok()?.trim().to_string();
    (!value.is_empty()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::types::AgentInteractionPolicy;
    use crate::scheduler::placement::{
        PlacementConstraint, PlacementConstraintSelector, PlacementPolicy, PlacementStrategy,
    };
    use crate::store::replicated::agents::open_agent_store;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};
    use mantissa_store::uuid_key::UuidKey;
    use std::sync::Arc;
    use tempfile::tempdir;

    /// Builds one deterministic resolved execution spec used by agent store tests.
    fn sample_execution() -> ResolvedExecutionSpec {
        ResolvedExecutionSpec {
            resolved_execution: None,
            sandbox_policy: None,
            image: "ghcr.io/demo/agent:v1".to_string(),
            command: vec!["agent".to_string()],
            tty: true,
            cpu_millis: 500,
            memory_bytes: 256 * 1024 * 1024,
            gpu: mantissa_client::gpu::GpuRequest {
                count: 1,
                model: "H100".into(),
                min_memory_bytes: 70 << 30,
                min_compute_capability: "9.0".parse().unwrap(),
            },
            restart_policy: None,
            termination_grace_period_secs: Some(30),
            pre_stop_command: None,
            liveness: None,
            env: Vec::new(),
            registry_auth: Some(crate::workload::model::WorkloadSecretReference {
                name: "application-registry".to_string(),
                version_id: Some(Uuid::new_v4()),
            }),
            secret_files: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            ports: Vec::new(),
            placement: PlacementPolicy {
                constraints: vec![
                    PlacementConstraint::eq(
                        PlacementConstraintSelector::node_label("agent.pool"),
                        "interactive",
                    )
                    .expect("agent placement constraint should parse"),
                ],
                strategy: PlacementStrategy::Spread,
            },
        }
    }

    /// Builds one deterministic agent session record used by store codec tests.
    fn sample_session() -> AgentSessionSpecValue {
        let mut session = AgentSessionSpecValue::new(
            Uuid::new_v4(),
            "demo-agent",
            sample_execution(),
            ExecutionPlatform::Oci,
            IsolationMode::Sandboxed,
            Some("default".to_string()),
            AgentWorkspacePolicy::default(),
            AgentToolPolicy {
                allowed_tools: vec!["shell".to_string()],
                allow_network: true,
                allow_pty: true,
                allow_write: false,
            },
            AgentCheckpointPolicy::default(),
            AgentInteractionPolicy::default(),
            Some("inspect the workspace".to_string()),
        );
        session.created_at = "2026-03-25T12:00:00Z".to_string();
        session.updated_at = "2026-03-25T12:01:00Z".to_string();
        session.phase_version = 2;
        session.status = AgentSessionStatus::Queued;
        session.status_detail = Some("queued".to_string());
        session
    }

    /// Builds one deterministic agent run record used by store codec tests.
    fn sample_run(session: &AgentSessionSpecValue) -> AgentRunSpecValue {
        let mut run = AgentRunSpecValue::new(
            Uuid::new_v4(),
            session.id,
            session.name.clone(),
            sample_execution(),
            ExecutionPlatform::Oci,
            IsolationMode::Sandboxed,
            Some("default".to_string()),
            Some("inspect the workspace".to_string()),
        );
        run.created_at = "2026-03-25T12:02:00Z".to_string();
        run.updated_at = "2026-03-25T12:03:00Z".to_string();
        run.phase_version = 4;
        run.status = AgentRunStatus::Running;
        run.status_detail = Some("running".to_string());
        run.workload_id = Some(Uuid::new_v4());
        run.started_at = Some("2026-03-25T12:02:30Z".to_string());
        run
    }

    /// Agent records should round-trip through the Cap'n Proto store-value codec.
    #[test]
    fn store_value_codec_roundtrips_agent_records() {
        let mut session = sample_session();
        session.bound_node_id = Some(Uuid::new_v4());
        session.saved_run_id = Some(Uuid::new_v4());
        session.discard_run_ids = vec![Uuid::new_v4()];
        session.submission_digest = blake3::hash(b"accepted agent submission")
            .as_bytes()
            .to_vec();

        // Disk ownership and ordering do not depend on retaining the first event.
        for _ in 0..80 {
            session.push_event(
                AgentEventKind::UserInput,
                None,
                Some("next prompt".into()),
                None,
            );
        }
        assert_eq!(session.events.len(), 64);
        assert!(session.event_sequence > 80);

        let (resolved, policy, _) = crate::workload::execution::test_execution_metadata();
        session.execution.resolved_execution = Some(resolved.clone());
        session.execution.sandbox_policy = Some(policy.clone());
        let mut run = sample_run(&session);
        run.bound_node_id = session.bound_node_id;
        run.restore_run_id = session.saved_run_id;
        run.task_epoch = 2;
        run.launch_attempt = 1;
        run.status = AgentRunStatus::Saving;
        run.cancel_requested = true;
        run.execution.resolved_execution = Some(resolved);
        run.execution.sandbox_policy = Some(policy);
        let records = [
            AgentRecordValue::Session(Box::new(session)),
            AgentRecordValue::Run(Box::new(run)),
        ];

        for record in records {
            let encoded = record
                .encode_store_value()
                .expect("encode agent store value");
            let decoded =
                AgentRecordValue::decode_store_value(&encoded).expect("decode agent store value");
            assert_eq!(decoded, record);
        }
    }

    /// A delayed queue announcement must not replace the completed run on its owner.
    #[tokio::test]
    async fn delayed_agent_gossip_preserves_the_completed_run() -> anyhow::Result<()> {
        let directory = tempdir()?;
        let db = mantissa_store::database::Database::create(directory.path().join("agents.redb"))?;
        let store = open_agent_store(Arc::new(db), Uuid::new_v4())?;
        let registry = crate::agents::AgentRegistry::new(store, Uuid::new_v4());
        let view = crate::cluster::ClusterViewId::legacy_default();
        let queued = sample_session();
        assert!(
            registry
                .commit(view, None, queued.clone(), None, None)
                .await?
        );

        let mut completed = queued.clone();
        completed.mark_waiting_input(Uuid::new_v4(), None);
        assert!(
            registry
                .commit(view, Some(&queued), completed.clone(), None, None)
                .await?
        );

        // A delayed writer cannot turn the old queued state into a fresh value.
        let mut delayed = queued.clone();
        delayed.advance_version();
        assert!(
            !registry
                .commit(view, Some(&queued), delayed, None, None)
                .await?
        );

        let current = registry.get_session(completed.id)?.expect("session");
        assert_eq!(current.status, AgentSessionStatus::WaitingInput);

        Ok(())
    }

    /// Leave both records at the start of verification so tests can
    /// interleave cancellation or a split with the disk hash.
    async fn pending_save(
        registry: &crate::agents::AgentRegistry,
        bound_node_id: Uuid,
    ) -> anyhow::Result<(AgentSessionSpecValue, AgentRunSpecValue)> {
        let view = crate::cluster::ClusterViewId::legacy_default();
        let mut session = sample_session();
        session.bound_node_id = Some(bound_node_id);
        session.saved_run_id = Some(Uuid::new_v4());
        let mut run = sample_run(&session);
        run.status = AgentRunStatus::Pending;
        run.bound_node_id = Some(bound_node_id);
        run.restore_run_id = session.saved_run_id;
        run.workload_id = None;
        session.mark_run_queued(run.id);
        assert!(
            registry
                .commit(view, None, session.clone(), None, Some(run.clone()))
                .await?
        );

        let mut saving = session.clone();
        let mut candidate = run.clone();
        candidate.bind_workload(run.id, None);
        candidate.mark_saving();
        saving.advance_version();
        assert!(
            registry
                .commit(
                    view,
                    Some(&session),
                    saving.clone(),
                    Some(&run),
                    Some(candidate.clone())
                )
                .await?
        );

        Ok((saving, candidate))
    }

    /// The verifier may finish during pruning. An abort reopens the parent,
    /// while a committed split requires a fresh read and a child-view write.
    #[tokio::test]
    async fn pending_save_retries_only_in_the_writable_view() -> anyhow::Result<()> {
        use crate::cluster::{ClusterId, ClusterViewId};
        use crate::store::replicated::cluster_views::ClusterViewStore;

        let directory = tempdir()?;
        let db = Arc::new(mantissa_store::database::Database::create(
            directory.path().join("agents.redb"),
        )?);
        let node = Uuid::new_v4();
        let views = ClusterViewStore::new(db.clone(), node)?;
        let store = open_agent_store(db.clone(), node)?;
        let registry = crate::agents::AgentRegistry::new(store.clone(), node);
        let peer = crate::agents::AgentRegistry::new(store, Uuid::new_v4());
        let parent = ClusterViewId::legacy_default();
        let child = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);

        for (case, target) in [("abort", parent), ("commit", child)] {
            let (session, run) = pending_save(&registry, node).await?;
            let publish = async |writer: &crate::agents::AgentRegistry, view| {
                let mut next = session.clone();
                let mut verified = run.clone();
                next.mark_waiting_input(run.id, None);
                next.saved_run_id = Some(run.id);
                verified.mark_succeeded(Some(0), None);

                writer
                    .commit(view, Some(&session), next, Some(&run), Some(verified))
                    .await
            };

            let split = Uuid::new_v4();
            views.pause_split_view_writes(parent, split)?;
            assert!(ClusterViewStore::check_launch_view(&db, parent).is_err());
            assert!(
                publish(&registry, parent).await.is_err(),
                "{case} allowed a paused save"
            );

            if target == parent {
                views.resume_aborted_split_view_writes(split)?;
            } else {
                views.install_cluster_transition(split, child, &[parent], &Default::default())?;
                assert!(ClusterViewStore::check_launch_view(&db, parent).is_err());
                assert!(
                    publish(&registry, parent).await.is_err(),
                    "accepted the old view"
                );
            }

            ClusterViewStore::check_launch_view(&db, target)?;
            assert!(
                publish(&peer, target).await.is_err(),
                "{case} allowed a remote save"
            );
            assert_eq!(registry.get_session(session.id)?.as_ref(), Some(&session));
            assert_eq!(registry.get_run(run.id)?.as_ref(), Some(&run));
            assert!(
                publish(&registry, target).await?,
                "{case} blocked the bound node"
            );
            assert!(
                !publish(&registry, target).await?,
                "{case} repeated the same save"
            );
        }

        Ok(())
    }

    /// Reproduce the order of writes when cancellation commits while the
    /// image worker is hashing a disk. Its late success must change neither row.
    #[tokio::test]
    async fn cancellation_during_verification_keeps_the_previous_disk() -> anyhow::Result<()> {
        let directory = tempdir()?;
        let db = mantissa_store::database::Database::create(directory.path().join("agents.redb"))?;
        let bound_node_id = Uuid::new_v4();
        let store = open_agent_store(Arc::new(db), bound_node_id)?;
        let registry = crate::agents::AgentRegistry::new(store, bound_node_id);
        let view = crate::cluster::ClusterViewId::legacy_default();

        let (saving, candidate) = pending_save(&registry, bound_node_id).await?;
        let mut cancelling = saving.clone();
        let mut cancelled = candidate.clone();
        cancelling.mark_cancel_requested(candidate.id, None);
        cancelled.request_cancel(None);
        assert!(
            registry
                .commit(
                    view,
                    Some(&saving),
                    cancelling.clone(),
                    Some(&candidate),
                    Some(cancelled.clone())
                )
                .await?
        );

        let mut published = saving.clone();
        let mut verified = candidate.clone();
        published.mark_waiting_input(candidate.id, None);
        published.saved_run_id = Some(candidate.id);
        verified.mark_succeeded(Some(0), None);
        let committed = registry
            .commit(
                view,
                Some(&saving),
                published,
                Some(&candidate),
                Some(verified),
            )
            .await?;

        assert!(!committed, "published the disk after cancellation");
        assert_eq!(registry.get_session(saving.id)?, Some(cancelling));
        assert_eq!(registry.get_run(candidate.id)?, Some(cancelled));

        Ok(())
    }

    /// Neither a stale view nor an input racing a run tombstone may update
    /// just the session half of the checked batch.
    #[tokio::test]
    async fn checked_agent_batch_protects_owner_view_and_tombstones() -> anyhow::Result<()> {
        let directory = tempdir()?;
        let db = mantissa_store::database::Database::create(directory.path().join("agents.redb"))?;
        let bound_node_id = Uuid::new_v4();
        let store = open_agent_store(Arc::new(db), bound_node_id)?;
        let registry = crate::agents::AgentRegistry::new(store.clone(), bound_node_id);
        let peer = crate::agents::AgentRegistry::new(store.clone(), Uuid::new_v4());
        let view = crate::cluster::ClusterViewId::legacy_default();
        let mut session = sample_session();
        session.bound_node_id = Some(bound_node_id);
        let mut run = sample_run(&session);
        run.status = AgentRunStatus::Pending;
        run.bound_node_id = Some(bound_node_id);
        run.workload_id = None;
        session.mark_run_queued(run.id);

        let write = async |registry: &crate::agents::AgentRegistry, view| {
            registry
                .commit(view, None, session.clone(), None, Some(run.clone()))
                .await
        };
        let other_view = crate::cluster::ClusterViewId::new(
            crate::cluster::ClusterId::from_uuid(Uuid::new_v4()),
            1,
        );

        assert!(
            write(&peer, view).await.is_err(),
            "peer accepted a session bound to another node"
        );
        assert!(
            write(&registry, other_view).await.is_err(),
            "accepted the wrong view"
        );
        assert!(registry.get_run(run.id)?.is_none());

        let key = UuidKey::from(run.id);
        store.remove(&key).await?;
        assert!(
            write(&registry, view).await.is_err(),
            "revived a deleted run"
        );
        assert!(registry.get_session(session.id)?.is_none());
        assert!(store.has_tombstone(&key)?);

        Ok(())
    }

    /// Reopening the agent store should decode Cap'n Proto MVReg rows from Redb.
    #[tokio::test]
    async fn agent_store_reopens_capnp_rows() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("agent-reopen-{}.redb", Uuid::new_v4()));
        let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let session = sample_session();
        let run = sample_run(&session);
        let session_record = AgentRecordValue::Session(Box::new(session.clone()));
        let run_record = AgentRecordValue::Run(Box::new(run.clone()));
        let session_key = UuidKey::from(session.id);
        let run_key = UuidKey::from(run.id);

        {
            let store = open_agent_store(db.clone(), actor).expect("open agent store");
            store
                .upsert(&session_key, session_record.clone())
                .await
                .expect("upsert agent session");
            store
                .upsert(&run_key, run_record.clone())
                .await
                .expect("upsert agent run");
        }

        let reopened = open_agent_store(db, actor).expect("reopen agent store");
        reopened
            .rebuild_mst_from_disk()
            .await
            .expect("rebuild agent MST");
        let session_snapshot = reopened
            .get_snapshot(&session_key)
            .expect("lookup reopened session")
            .expect("session present");
        let run_snapshot = reopened
            .get_snapshot(&run_key)
            .expect("lookup reopened run")
            .expect("run present");

        assert_eq!(session_snapshot.as_slice(), &[session_record]);
        assert_eq!(run_snapshot.as_slice(), &[run_record]);
    }
}
