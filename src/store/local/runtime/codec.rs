use std::io;

use mantissa_protocol::{read_path, runtime_capnp as wire};
use uuid::Uuid;

use crate::runtime::records::{
    RuntimeAttachment, RuntimeAttachmentSource, RuntimeInstanceRecord, RuntimeProcessIdentity,
};
use crate::runtime::resources::RuntimeOverhead;
use crate::runtime::types::RuntimeInstanceRef;
use crate::store::tx::into_io;
use crate::workload::execution::codec::{read_resources, write_resources};

/// Encodes local ownership with the same typed resource records used during admission.
pub(super) fn encode(record: &RuntimeInstanceRecord) -> Vec<u8> {
    let mut message = capnp::message::Builder::new_default();
    let mut builder = message.init_root::<wire::instance_record::Builder<'_>>();
    builder.set_workload_id(record.workload_id.as_bytes());
    builder.set_task_epoch(record.task_epoch);
    builder.set_launch_id(record.launch_id.as_bytes());
    builder.set_backend_kind(&record.runtime.backend_kind);
    builder.set_handle(&record.runtime.handle);
    builder.set_boot_generation(record.boot_generation);
    builder.set_reserved_storage_bytes(record.reserved_storage_bytes);
    builder.set_backend_state(&record.backend_state);
    write_resources(&record.resources, builder.reborrow().init_resources());
    record
        .resources
        .overhead
        .write_capnp(builder.reborrow().init_overhead());

    if let Some(process) = record.process {
        let mut target = builder.reborrow().init_process();
        target.set_pid(process.pid);
        target.set_start_time_ticks(process.start_time_ticks);
        target.set_host_boot_id(process.host_boot_id.as_bytes());
    }

    let mut paths = builder
        .reborrow()
        .init_owned_paths(record.owned_paths.len() as u32);
    for (index, path) in record.owned_paths.iter().enumerate() {
        paths.set(index as u32, path.as_os_str().as_encoded_bytes());
    }

    let mut attachments = builder
        .reborrow()
        .init_attachments(record.attachments.len() as u32);
    for (index, attachment) in record.attachments.iter().enumerate() {
        let mut target = attachments.reborrow().get(index as u32);
        target.set_id(attachment.id.as_bytes());
        target.set_target(attachment.target.as_os_str().as_encoded_bytes());
        target.set_read_only(attachment.read_only);

        match &attachment.source {
            RuntimeAttachmentSource::HostPath(path) => target
                .init_source()
                .set_host_path(path.as_os_str().as_encoded_bytes()),
            RuntimeAttachmentSource::BlockDevice(path) => target
                .init_source()
                .set_block_device(path.as_os_str().as_encoded_bytes()),
        }
    }

    let mut slots = builder
        .reborrow()
        .init_slot_ids(record.slot_ids.len() as u32);
    for (index, slot) in record.slot_ids.iter().enumerate() {
        slots.set(index as u32, *slot);
    }

    let mut devices = builder.init_gpu_device_ids(record.gpu_device_ids.len() as u32);
    for (index, device) in record.gpu_device_ids.iter().enumerate() {
        devices.set(index as u32, device);
    }

    capnp::serialize::write_message_to_words(&message)
}

/// Restores ownership without admitting paths, PIDs, or decrypted values into replicated stores.
pub(super) fn decode(bytes: &[u8]) -> io::Result<RuntimeInstanceRecord> {
    let message = capnp::serialize::read_message(
        &mut io::Cursor::new(bytes),
        capnp::message::ReaderOptions::new(),
    )
    .map_err(into_io)?;
    let reader = message
        .get_root::<wire::instance_record::Reader<'_>>()
        .map_err(into_io)?;
    decode_record(reader).map_err(into_io)
}

/// Checks identities and resource arithmetic before recovery can adopt any saved resources.
fn decode_record(
    reader: wire::instance_record::Reader<'_>,
) -> capnp::Result<RuntimeInstanceRecord> {
    let workload_id = read_uuid(reader.get_workload_id()?)?;
    let launch_id = read_uuid(reader.get_launch_id()?)?;
    let resources = reader.get_resources()?;
    let resources = read_resources(
        resources,
        RuntimeOverhead::read_capnp(reader.get_overhead()?),
        resources.get_vcpus() != 0,
        !reader.get_gpu_device_ids()?.is_empty(),
    )?;
    let process = if reader.has_process() {
        let value = reader.get_process()?;
        Some(RuntimeProcessIdentity {
            pid: value.get_pid(),
            start_time_ticks: value.get_start_time_ticks(),
            host_boot_id: read_uuid(value.get_host_boot_id()?)?,
        })
    } else {
        None
    };

    let mut attachments = Vec::new();
    for value in reader.get_attachments()? {
        let source = match value.get_source().which()? {
            wire::attachment::source::HostPath(path) => {
                RuntimeAttachmentSource::HostPath(read_path(path?)?)
            }
            wire::attachment::source::BlockDevice(path) => {
                RuntimeAttachmentSource::BlockDevice(read_path(path?)?)
            }
        };
        attachments.push(RuntimeAttachment {
            id: read_uuid(value.get_id()?)?,
            source,
            target: read_path(value.get_target()?)?,
            read_only: value.get_read_only(),
        });
    }

    Ok(RuntimeInstanceRecord {
        workload_id,
        task_epoch: reader.get_task_epoch(),
        launch_id,
        runtime: RuntimeInstanceRef::new(
            reader.get_backend_kind()?.to_str()?,
            reader.get_handle()?.to_str()?,
        ),
        boot_generation: reader.get_boot_generation(),
        process,
        owned_paths: reader
            .get_owned_paths()?
            .iter()
            .map(|path| read_path(path?))
            .collect::<capnp::Result<_>>()?,
        attachments,
        slot_ids: reader.get_slot_ids()?.iter().collect(),
        gpu_device_ids: reader
            .get_gpu_device_ids()?
            .iter()
            .map(|value| Ok(value?.to_str()?.to_owned()))
            .collect::<capnp::Result<_>>()?,
        resources,
        reserved_storage_bytes: reader.get_reserved_storage_bytes(),
        backend_state: reader.get_backend_state()?.to_vec(),
    })
}

/// Rejects truncated IDs so cleanup can never target a different workload or attachment.
fn read_uuid(bytes: &[u8]) -> capnp::Result<Uuid> {
    Uuid::from_slice(bytes).map_err(|error| capnp::Error::failed(error.to_string()))
}
