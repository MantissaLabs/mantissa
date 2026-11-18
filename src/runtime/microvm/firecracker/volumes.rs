use std::os::unix::fs::{FileTypeExt, MetadataExt};

use anyhow::Context;
use mantissa_guest::model::{BlockMount, Filesystem, MountOwnership};

use crate::runtime::records::{RuntimeAttachment, RuntimeAttachmentSource};
use crate::volumes::types::ReplicatedVolumeFilesystem;

use super::*;

impl FirecrackerRuntimeBackend {
    /// Claims and grants each drive to the reserved jail user before the VMM can boot.
    pub(super) async fn prepare_volumes(&self, instance: &mut Instance) -> RuntimeResult<()> {
        if instance.volume_requests.is_empty() {
            return Ok(());
        }

        let storage = self.volume_runtime()?;
        let configuration = instance
            .configuration
            .as_mut()
            .ok_or_else(|| failure("guest volume configuration is unavailable"))?;

        for (index, request) in instance.volume_requests.iter().enumerate() {
            instance.deadline.check("preparing runtime volumes")?;
            let device = storage
                .attach_guest_volume(
                    request.key,
                    instance.record.launch_id,
                    instance.record.workload_id,
                    request.filesystem,
                )
                .await
                .map_err(failure)?;
            let drive_id = format!("volume-{index}");
            let serial = host::create_volume_alias(
                &instance.paths,
                &drive_id,
                instance.state.uid,
                device.device_number,
                request.read_only,
            )
            .map_err(failure)?;
            let target = request
                .target
                .to_str()
                .ok_or_else(|| failure("guest volume destination must be UTF-8"))?;
            let filesystem = match request.filesystem {
                ReplicatedVolumeFilesystem::Ext4 => Filesystem::Ext4,
                ReplicatedVolumeFilesystem::Xfs => Filesystem::Xfs,
            };
            let (uid, gid) = request.ownership.resolve_ids(0, 0);

            configuration.mounts.push(BlockMount {
                drive_id,
                serial,
                filesystem,
                filesystem_uuid: device.filesystem_id.to_string(),
                target: target.into(),
                read_only: request.read_only,
                ownership: Some(MountOwnership {
                    uid,
                    gid,
                    mode: request.ownership.directory_mode(),
                }),
            });
            instance.record.attachments.push(RuntimeAttachment {
                id: *request.key.volume_id().as_uuid(),
                source: RuntimeAttachmentSource::BlockDevice(device.path),
                target: request.target.clone(),
                read_only: request.read_only,
            });
        }

        configuration.validate().map_err(failure)?;
        instance.volume_requests.clear();

        self.save(instance, Stage::Preparing)
    }

    /// Verifies the writer and the exact kernel device before start or recovery can keep using it.
    pub(super) async fn check_launch_volumes(&self, instance: &Instance) -> RuntimeResult<()> {
        if instance.state.volumes.is_empty() {
            return Ok(());
        }

        let storage = self.volume_runtime()?;
        let attachments = &instance.record.attachments;
        if attachments.len() != instance.state.volumes.len() {
            return Err(failure("microVM volume inventory is incomplete"));
        }

        for (index, (key, attachment)) in instance.state.volumes.iter().zip(attachments).enumerate()
        {
            let RuntimeAttachmentSource::BlockDevice(path) = &attachment.source else {
                return Err(failure("microVM volume is not a block device"));
            };
            if attachment.id != *key.volume_id().as_uuid()
                || !storage
                    .guest_volume_is_serving(*key, instance.record.launch_id)
                    .await
                    .map_err(failure)?
            {
                return Err(failure("microVM no longer owns a serving volume"));
            }

            let alias = instance.paths.root.join(format!("volume-{index}"));
            let source = std::fs::metadata(path)
                .context("inspect mapped volume")
                .map_err(failure)?;
            let granted = std::fs::symlink_metadata(alias)
                .context("inspect jailed volume")
                .map_err(failure)?;
            if !granted.file_type().is_block_device() || granted.rdev() != source.rdev() {
                return Err(failure("jailed volume differs from the mapped device"));
            }
        }

        Ok(())
    }

    /// Releases storage only after the instance has lost access to every jail device.
    pub(super) async fn release_launch_volumes(&self, instance: &Instance) -> RuntimeResult<()> {
        if instance.state.volumes.is_empty() {
            return Ok(());
        }

        let storage = self.volume_runtime()?;
        for key in &instance.state.volumes {
            storage
                .release_guest_volume(*key, instance.record.launch_id)
                .await
                .map_err(failure)?;
        }

        Ok(())
    }

    /// Keeps incomplete recovery records when storage inventory is unavailable.
    fn volume_runtime(
        &self,
    ) -> RuntimeResult<&crate::volumes::replicated::ReplicatedVolumeRuntime> {
        self.inner
            .volumes
            .as_deref()
            .ok_or_else(|| failure("replicated-volume runtime is unavailable"))
    }
}
