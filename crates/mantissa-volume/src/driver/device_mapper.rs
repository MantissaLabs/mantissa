//! Stable dm-linear devices that map onto replicated ublk devices.
//!
//! Device-mapper state is derived from the local attachment and the running
//! kernel. It is never stored as another lifecycle phase.

use std::path::{Path, PathBuf};

use thiserror::Error;
#[cfg(any(test, target_os = "linux"))]
use uuid::Uuid;

use crate::catalog::ReplicaKey;
use crate::{VolumeBlockSizes, VolumeDescriptor, VolumeNodeId};
#[cfg(any(test, target_os = "linux"))]
use crate::{VolumeGeneration, VolumeId};

const DEVICE_MAPPER_SECTOR_BYTES: u64 = 512;
const MANTISSA_NAME_PREFIX: &str = "mantissa-rv-";
const MANTISSA_UUID_PREFIX: &str = "MANTISSA-RV-";
const DEVICE_MAPPER_NAME_MAX_BYTES: usize = 127;
const DEVICE_MAPPER_UUID_MAX_BYTES: usize = 128;

/// Linux major and minor numbers identifying one block device.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlockDeviceNumber {
    major: u32,
    minor: u32,
}

impl BlockDeviceNumber {
    /// Creates a device number read from checked kernel metadata.
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// Returns the Linux major number.
    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    /// Returns the Linux minor number.
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }
}

impl std::fmt::Display for BlockDeviceNumber {
    /// Writes the kernel's ordinary major:minor representation.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:{}", self.major, self.minor)
    }
}

/// Exact dm-linear layout required for one replicated volume generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MappedVolumeLayout {
    identity: MappedVolumeIdentity,
    capacity_bytes: u64,
    block_sizes: VolumeBlockSizes,
    underlying_device_path: PathBuf,
}

impl MappedVolumeLayout {
    /// Derives one mapped device from the current descriptor and underlying device.
    pub fn new(
        node_id: VolumeNodeId,
        descriptor: &VolumeDescriptor,
        underlying_device_path: impl Into<PathBuf>,
    ) -> Result<Self, MappedVolumeError> {
        let capacity_bytes = descriptor.capacity().bytes();
        if !capacity_bytes.is_multiple_of(DEVICE_MAPPER_SECTOR_BYTES) {
            return Err(MappedVolumeError::CapacityNotSectorAligned { capacity_bytes });
        }
        Ok(Self {
            identity: MappedVolumeIdentity::new(node_id, ReplicaKey::from(descriptor))?,
            capacity_bytes,
            block_sizes: descriptor.block_sizes(),
            underlying_device_path: underlying_device_path.into(),
        })
    }

    /// Returns the volume generation represented by this mapping.
    #[must_use]
    pub const fn key(&self) -> ReplicaKey {
        self.identity.key
    }

    /// Returns the local volume node that owns this kernel mapping.
    #[must_use]
    pub const fn node_id(&self) -> VolumeNodeId {
        self.identity.node_id
    }

    /// Returns the deterministic path after creation or verification succeeds.
    #[must_use]
    pub fn expected_path(&self) -> &Path {
        &self.identity.path
    }

    /// Returns the private ublk path used by the linear target.
    #[must_use]
    pub fn underlying_device_path(&self) -> &Path {
        &self.underlying_device_path
    }

    /// Returns the byte capacity exposed by the mapped device.
    #[must_use]
    pub const fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// Returns the block sizes the mapped device must preserve.
    #[must_use]
    pub const fn block_sizes(&self) -> VolumeBlockSizes {
        self.block_sizes
    }

    /// Returns the number of 512-byte sectors required by dm-linear.
    #[must_use]
    #[cfg(target_os = "linux")]
    const fn device_mapper_sectors(&self) -> u64 {
        self.capacity_bytes / DEVICE_MAPPER_SECTOR_BYTES
    }
}

/// Filesystem-facing path proven to use the exact expected dm-linear table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MappedVolumePath(PathBuf);

impl MappedVolumePath {
    /// Returns the deterministic /dev/mapper path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Returns ownership of the deterministic path.
    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

/// One kernel mapping whose exact UUID proves Mantissa ownership.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedMappedVolume {
    node_id: VolumeNodeId,
    key: ReplicaKey,
    name: String,
    uuid: String,
    device_number: BlockDeviceNumber,
    underlying_device_numbers: Vec<BlockDeviceNumber>,
}

impl OwnedMappedVolume {
    /// Returns the local volume node encoded in the device-mapper UUID.
    #[must_use]
    pub const fn node_id(&self) -> VolumeNodeId {
        self.node_id
    }

    /// Returns the volume generation encoded in the device-mapper UUID.
    #[must_use]
    pub const fn key(&self) -> ReplicaKey {
        self.key
    }

    /// Returns the actual kernel mapping name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the exact ownership UUID read from the kernel.
    #[must_use]
    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    /// Returns the mapped device's kernel number.
    #[must_use]
    pub const fn device_number(&self) -> BlockDeviceNumber {
        self.device_number
    }

    /// Returns every underlying device referenced by its active or inactive table.
    #[must_use]
    pub fn underlying_device_numbers(&self) -> &[BlockDeviceNumber] {
        &self.underlying_device_numbers
    }
}

/// Failure while checking or changing a mapped replicated-volume device.
#[derive(Debug, Error)]
pub enum MappedVolumeError {
    /// This operating system cannot provide Linux device-mapper volumes.
    #[error("mapped replicated volumes are unsupported on this operating system")]
    UnsupportedPlatform,

    /// The volume cannot be expressed in 512-byte device-mapper sectors.
    #[error("mapped volume capacity {capacity_bytes} is not aligned to a 512-byte sector")]
    CapacityNotSectorAligned {
        /// Invalid logical capacity from the descriptor.
        capacity_bytes: u64,
    },

    /// A deterministic identity exceeded a kernel limit or could not be parsed.
    #[error("invalid mapped volume identity: {reason}")]
    InvalidIdentity {
        /// Precise identity failure.
        reason: String,
    },

    /// A required host facility is unavailable.
    #[error("device-mapper is unavailable: {reason}")]
    Unavailable {
        /// Precise missing facility.
        reason: String,
    },

    /// A kernel device-mapper operation failed.
    #[error("device-mapper {operation} failed: {message}")]
    Kernel {
        /// Short operation name.
        operation: &'static str,
        /// Dependency error text without leaking its type.
        message: String,
    },

    /// A block-device metadata check failed.
    #[error("check block device '{}': {message}", path.display())]
    BlockDevice {
        /// Path being checked.
        path: PathBuf,
        /// Precise metadata failure.
        message: String,
    },

    /// The expected mapping name is owned by another application.
    #[error("mapped volume name '{name}' belongs to foreign device-mapper UUID {actual_uuid:?}")]
    ForeignName {
        /// Deterministic name that collided.
        name: String,
        /// Foreign or missing UUID.
        actual_uuid: Option<String>,
    },

    /// One Mantissa UUID exists under a non-deterministic name.
    #[error("mapped volume UUID '{uuid}' exists under unexpected name '{actual_name}'")]
    WrongName {
        /// Deterministic UUID.
        uuid: String,
        /// Actual kernel name.
        actual_name: String,
    },

    /// More than one mapping claims the same Mantissa UUID.
    #[error("mapped volume UUID '{uuid}' is used by {count} kernel mappings")]
    DuplicateUuid {
        /// Duplicated deterministic UUID.
        uuid: String,
        /// Number of mappings using it.
        count: usize,
    },

    /// A Mantissa-owned mapping does not have its required state or table.
    #[error("mapped volume '{name}' is not exact: {reason}")]
    WrongLayout {
        /// Kernel mapping name.
        name: String,
        /// Precise mismatch.
        reason: String,
    },
}

/// Deterministic device-mapper identity scoped to one local volume runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
struct MappedVolumeIdentity {
    node_id: VolumeNodeId,
    key: ReplicaKey,
    name: String,
    uuid: String,
    path: PathBuf,
}

impl MappedVolumeIdentity {
    /// Builds and validates the exact kernel name, UUID, and path.
    fn new(node_id: VolumeNodeId, key: ReplicaKey) -> Result<Self, MappedVolumeError> {
        let node = node_id.as_uuid().simple();
        let volume = key.volume_id().as_uuid().simple();
        let generation = key.generation().get();
        let name = format!("{MANTISSA_NAME_PREFIX}{node}-{volume}-g{generation}");
        let uuid = format!("{MANTISSA_UUID_PREFIX}{node}-V{volume}-G{generation}");
        validate_identity_value("name", &name, DEVICE_MAPPER_NAME_MAX_BYTES)?;
        validate_identity_value("UUID", &uuid, DEVICE_MAPPER_UUID_MAX_BYTES)?;
        let path = PathBuf::from("/dev/mapper").join(&name);
        Ok(Self {
            node_id,
            key,
            name,
            uuid,
            path,
        })
    }

    /// Parses only the exact UUID namespace emitted by this module.
    #[cfg(any(test, target_os = "linux"))]
    fn from_uuid(value: &str) -> Option<Self> {
        let body = value.strip_prefix(MANTISSA_UUID_PREFIX)?;
        let (node, volume_and_generation) = body.split_once("-V")?;
        let (volume, generation) = volume_and_generation.split_once("-G")?;
        if node.len() != 32 || volume.len() != 32 || generation.is_empty() {
            return None;
        }
        let node_id = VolumeNodeId::new(Uuid::parse_str(node).ok()?).ok()?;
        let volume_id = VolumeId::new(Uuid::parse_str(volume).ok()?).ok()?;
        let generation = VolumeGeneration::new(generation.parse::<u64>().ok()?).ok()?;
        let identity = Self::new(node_id, ReplicaKey::new(volume_id, generation)).ok()?;
        (identity.uuid == value).then_some(identity)
    }
}

/// Rejects values the kernel identifier arrays cannot store exactly.
fn validate_identity_value(
    field: &'static str,
    value: &str,
    maximum_bytes: usize,
) -> Result<(), MappedVolumeError> {
    if value.is_empty() || !value.is_ascii() || value.len() > maximum_bytes {
        return Err(MappedVolumeError::InvalidIdentity {
            reason: format!(
                "device-mapper {field} has {} bytes; expected 1..={maximum_bytes} ASCII bytes",
                value.len()
            ),
        });
    }
    Ok(())
}

/// Raw target row returned by device-mapper table inspection.
#[cfg(any(test, target_os = "linux"))]
type RawTarget = (u64, u64, String, String);

/// Checks one active or inactive table against the expected volume layout.
#[cfg(any(test, target_os = "linux"))]
fn validate_linear_table(
    name: &str,
    table: &[RawTarget],
    sectors: u64,
    underlying_device: BlockDeviceNumber,
) -> Result<(), MappedVolumeError> {
    let [target] = table else {
        return Err(MappedVolumeError::WrongLayout {
            name: name.to_string(),
            reason: format!("expected one linear target, found {}", table.len()),
        });
    };
    if target.0 != 0 || target.1 != sectors || target.2 != "linear" {
        return Err(MappedVolumeError::WrongLayout {
            name: name.to_string(),
            reason: format!(
                "expected target '0 {sectors} linear', found '{} {} {}'",
                target.0, target.1, target.2
            ),
        });
    }
    let mut parameters = target.3.split_ascii_whitespace();
    let actual_device = parameters.next().and_then(parse_device_number);
    let offset = parameters
        .next()
        .and_then(|value| value.parse::<u64>().ok());
    if parameters.next().is_some() || actual_device != Some(underlying_device) || offset != Some(0)
    {
        return Err(MappedVolumeError::WrongLayout {
            name: name.to_string(),
            reason: format!(
                "expected linear parameters '{underlying_device} 0', found '{}'",
                target.3
            ),
        });
    }
    Ok(())
}

/// One saved device candidate reduced to the values stored in a linear table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, target_os = "linux"))]
struct SavedLinearLayout {
    sectors: u64,
    underlying_device: BlockDeviceNumber,
}

/// Selects the saved device used by the active table and checks any pending table.
#[cfg(any(test, target_os = "linux"))]
fn select_saved_linear_layout(
    name: &str,
    active: &[RawTarget],
    inactive: &[RawTarget],
    candidates: &[SavedLinearLayout],
) -> Result<usize, MappedVolumeError> {
    let matching = |table: &[RawTarget]| {
        candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                validate_linear_table(name, table, candidate.sectors, candidate.underlying_device)
                    .is_ok()
                    .then_some(index)
            })
            .collect::<Vec<_>>()
    };
    let active_matches = matching(active);
    let inactive_matches = if inactive.is_empty() {
        Vec::new()
    } else {
        matching(inactive)
    };
    if active_matches.len() != 1 || (!inactive.is_empty() && inactive_matches.len() != 1) {
        return Err(MappedVolumeError::WrongLayout {
            name: name.to_string(),
            reason: format!(
                "saved layouts match active={} and inactive={} tables",
                active_matches.len(),
                inactive_matches.len()
            ),
        });
    }
    if let Some(inactive_index) = inactive_matches.first().copied()
        && candidates[inactive_index].sectors <= candidates[active_matches[0]].sectors
    {
        return Err(MappedVolumeError::WrongLayout {
            name: name.to_string(),
            reason: "inactive saved layout is not expanded than the active layout".to_string(),
        });
    }
    Ok(active_matches[0])
}

/// Next safe action derived from exact active and inactive linear tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(any(test, target_os = "linux"))]
enum ExpansionAction {
    /// The expanded table is already active. Resume it if it is suspended.
    Finish,
    /// The old table is active and the expanded table must be loaded.
    LoadExpandedTable,
    /// The expanded table is loaded and must atomically replace the old table.
    ActivateExpandedTable,
}

/// Classifies only the states that interrupted mapped-volume expansion may leave behind.
#[cfg(any(test, target_os = "linux"))]
fn classify_expansion(
    name: &str,
    active: &[RawTarget],
    inactive: &[RawTarget],
    suspended: bool,
    current: SavedLinearLayout,
    expanded: SavedLinearLayout,
) -> Result<ExpansionAction, MappedVolumeError> {
    let active_is_current =
        validate_linear_table(name, active, current.sectors, current.underlying_device).is_ok();
    let active_is_expanded =
        validate_linear_table(name, active, expanded.sectors, expanded.underlying_device).is_ok();
    let inactive_is_expanded =
        validate_linear_table(name, inactive, expanded.sectors, expanded.underlying_device).is_ok();

    if active_is_expanded && inactive.is_empty() {
        return Ok(ExpansionAction::Finish);
    }
    if active_is_current && inactive.is_empty() {
        return Ok(ExpansionAction::LoadExpandedTable);
    }
    if active_is_current && inactive_is_expanded {
        return Ok(ExpansionAction::ActivateExpandedTable);
    }
    Err(MappedVolumeError::WrongLayout {
        name: name.to_string(),
        reason: format!(
            "mapped-volume expansion found active_targets={}, inactive_targets={}, suspended={suspended}",
            active.len(),
            inactive.len()
        ),
    })
}

/// Parses one kernel major:minor pair without accepting path aliases.
#[cfg(any(test, target_os = "linux"))]
fn parse_device_number(value: &str) -> Option<BlockDeviceNumber> {
    let (major, minor) = value.split_once(':')?;
    Some(BlockDeviceNumber::new(
        major.parse().ok()?,
        minor.parse().ok()?,
    ))
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use devicemapper::errors::Error as DmCoreError;
    use devicemapper::{
        DM, DevId, Device, DeviceInfo, DmError, DmFlags, DmName, DmOptions, DmUuid,
    };
    use nix::sys::stat::{major, minor};

    use super::{
        BlockDeviceNumber, ExpansionAction, MappedVolumeError, MappedVolumeIdentity,
        MappedVolumeLayout, MappedVolumePath, OwnedMappedVolume, RawTarget, ReplicaKey,
        SavedLinearLayout, VolumeNodeId, classify_expansion, select_saved_linear_layout,
        validate_linear_table,
    };

    /// Shared access to the node-wide device-mapper control device.
    #[derive(Clone)]
    pub struct MappedVolumeSystem {
        inner: Arc<LinuxMappedVolumeSystem>,
    }

    /// Linux device-mapper context retained for the daemon lifetime.
    struct LinuxMappedVolumeSystem {
        dm: DM,
    }

    /// Existing state relevant to one expected mapping.
    enum ExistingMapping {
        Absent,
        Empty,
        Inactive,
        Exact { info: DeviceInfo },
    }

    impl MappedVolumeSystem {
        /// Opens the standard Linux device-mapper control device.
        pub fn new() -> Result<Self, MappedVolumeError> {
            let dm = DM::new().map_err(|error| kernel_error("open control device", error))?;
            Ok(Self {
                inner: Arc::new(LinuxMappedVolumeSystem { dm }),
            })
        }

        /// Checks the control path, udev, and the kernel's dm-linear target.
        pub fn require_features(&self) -> Result<(), MappedVolumeError> {
            let control = Path::new("/dev/mapper/control");
            let control_metadata =
                fs::metadata(control).map_err(|error| MappedVolumeError::Unavailable {
                    reason: format!("{} cannot be read: {error}", control.display()),
                })?;
            if !control_metadata.file_type().is_char_device() {
                return Err(MappedVolumeError::Unavailable {
                    reason: format!("{} is not a character device", control.display()),
                });
            }
            let udev_control = Path::new("/run/udev/control");
            let udev_metadata =
                fs::metadata(udev_control).map_err(|error| MappedVolumeError::Unavailable {
                    reason: format!("{} cannot be read: {error}", udev_control.display()),
                })?;
            if !udev_metadata.file_type().is_socket() {
                return Err(MappedVolumeError::Unavailable {
                    reason: format!("{} is not a Unix socket", udev_control.display()),
                });
            }
            let targets = self
                .inner
                .dm
                .list_versions()
                .map_err(|error| kernel_error("list targets", error))?;
            if !targets.iter().any(|(name, _, _, _)| name == "linear") {
                return Err(MappedVolumeError::Unavailable {
                    reason: "the kernel does not provide the dm-linear target".to_string(),
                });
            }
            Ok(())
        }

        /// Creates or verifies the exact active dm-linear mapping.
        pub fn create_or_verify(
            &self,
            layout: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            let underlying_device = block_device_number(layout.underlying_device_path())?;
            for _ in 0..4 {
                match self.inspect_existing(layout, underlying_device)? {
                    ExistingMapping::Absent => {
                        let name = dm_name(&layout.identity)?;
                        let uuid = dm_uuid(&layout.identity)?;
                        self.inner
                            .dm
                            .device_create(name, Some(uuid), DmOptions::default())
                            .map_err(|error| kernel_error("create mapped volume", error))?;
                    }
                    ExistingMapping::Empty => {
                        let table = expected_table(layout, underlying_device);
                        self.inner
                            .dm
                            .table_load(
                                &DevId::Name(dm_name(&layout.identity)?),
                                &table,
                                DmOptions::default(),
                            )
                            .map_err(|error| kernel_error("load linear table", error))?;
                    }
                    ExistingMapping::Inactive => {
                        self.inner
                            .dm
                            .device_suspend(
                                &DevId::Name(dm_name(&layout.identity)?),
                                DmOptions::default(),
                            )
                            .map_err(|error| kernel_error("activate mapped volume", error))?;
                    }
                    ExistingMapping::Exact { info } => {
                        verify_mapped_path(layout, info.device())?;
                        return Ok(MappedVolumePath(layout.identity.path.clone()));
                    }
                }
            }
            Err(MappedVolumeError::WrongLayout {
                name: layout.identity.name.clone(),
                reason: "mapping did not reach its active state".to_string(),
            })
        }

        /// Verifies an existing mapping without creating or changing it.
        pub fn inspect(
            &self,
            layout: &MappedVolumeLayout,
        ) -> Result<Option<MappedVolumePath>, MappedVolumeError> {
            let underlying_device = block_device_number(layout.underlying_device_path())?;
            match self.inspect_existing(layout, underlying_device)? {
                ExistingMapping::Absent => Ok(None),
                ExistingMapping::Exact { info } => {
                    verify_mapped_path(layout, info.device())?;
                    Ok(Some(MappedVolumePath(layout.identity.path.clone())))
                }
                ExistingMapping::Empty | ExistingMapping::Inactive => {
                    Err(MappedVolumeError::WrongLayout {
                        name: layout.identity.name.clone(),
                        reason: "mapping is not active".to_string(),
                    })
                }
            }
        }

        /// Identifies the exact saved device selected by one active mapping.
        pub fn active_layout(
            &self,
            candidates: &[MappedVolumeLayout],
        ) -> Result<Option<usize>, MappedVolumeError> {
            let Some(first) = candidates.first() else {
                return Ok(None);
            };
            if candidates.iter().any(|candidate| {
                candidate.key() != first.key()
                    || candidate.block_sizes() != first.block_sizes()
                    || candidate.identity != first.identity
            }) {
                return Err(MappedVolumeError::WrongLayout {
                    name: first.identity.name.clone(),
                    reason: "saved layout candidates do not describe one mapped volume".to_string(),
                });
            }
            let devices = self.inner.all_mappings()?;
            let Some(found) = devices
                .iter()
                .find(|device| device.name == first.identity.name)
            else {
                return Ok(None);
            };
            if found.uuid.as_deref() != Some(first.identity.uuid.as_str()) {
                return Err(MappedVolumeError::ForeignName {
                    name: first.identity.name.clone(),
                    actual_uuid: found.uuid.clone(),
                });
            }
            let id = DevId::Name(dm_name(&first.identity)?);
            let active = self
                .inner
                .dm
                .table_status(
                    &id,
                    DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                )
                .map_err(|error| kernel_error("inspect active saved table", error))?
                .1;
            let inactive = self
                .inner
                .dm
                .table_status(
                    &id,
                    DmOptions::default()
                        .set_flags(DmFlags::DM_STATUS_TABLE | DmFlags::DM_QUERY_INACTIVE_TABLE),
                )
                .map_err(|error| kernel_error("inspect inactive saved table", error))?
                .1;
            let saved = candidates
                .iter()
                .map(|candidate| {
                    Ok(SavedLinearLayout {
                        sectors: candidate.device_mapper_sectors(),
                        underlying_device: block_device_number(candidate.underlying_device_path())?,
                    })
                })
                .collect::<Result<Vec<_>, MappedVolumeError>>()?;
            let selected =
                select_saved_linear_layout(&first.identity.name, &active, &inactive, &saved)?;
            verify_mapped_path(&candidates[selected], found.info.device())?;
            Ok(Some(selected))
        }

        /// Resumes one exact active saved mapping without accepting a pending table.
        pub fn resume_exact(
            &self,
            layout: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            let underlying_device = block_device_number(layout.underlying_device_path())?;
            let devices = self.inner.all_mappings()?;
            let found = devices
                .iter()
                .find(|device| device.name == layout.identity.name)
                .ok_or_else(|| MappedVolumeError::WrongLayout {
                    name: layout.identity.name.clone(),
                    reason: "saved mapped volume does not exist".to_string(),
                })?;
            if found.uuid.as_deref() != Some(layout.identity.uuid.as_str()) {
                return Err(MappedVolumeError::ForeignName {
                    name: layout.identity.name.clone(),
                    actual_uuid: found.uuid.clone(),
                });
            }
            let id = DevId::Name(dm_name(&layout.identity)?);
            for _ in 0..3 {
                let info =
                    self.inner.dm.device_info(&id).map_err(|error| {
                        kernel_error("inspect saved mapping before resume", error)
                    })?;
                let active = self
                    .inner
                    .dm
                    .table_status(
                        &id,
                        DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect saved active table", error))?
                    .1;
                let inactive = self
                    .inner
                    .dm
                    .table_status(
                        &id,
                        DmOptions::default()
                            .set_flags(DmFlags::DM_STATUS_TABLE | DmFlags::DM_QUERY_INACTIVE_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect saved inactive table", error))?
                    .1;
                validate_linear_table(
                    &layout.identity.name,
                    &active,
                    layout.device_mapper_sectors(),
                    underlying_device,
                )?;
                if !inactive.is_empty() {
                    return Err(MappedVolumeError::WrongLayout {
                        name: layout.identity.name.clone(),
                        reason: "saved mapping has an unfinished inactive table".to_string(),
                    });
                }
                if !info.flags().contains(DmFlags::DM_SUSPEND) {
                    verify_mapped_path(layout, info.device())?;
                    return Ok(MappedVolumePath(layout.identity.path.clone()));
                }
                self.inner
                    .dm
                    .device_suspend(&id, DmOptions::default())
                    .map_err(|error| kernel_error("resume exact saved mapping", error))?;
            }
            Err(MappedVolumeError::WrongLayout {
                name: layout.identity.name.clone(),
                reason: "saved mapping remained suspended after resume".to_string(),
            })
        }

        /// Suspends mapped I/O before its current replicated device is replaced.
        pub fn suspend_for_expansion(
            &self,
            current: &MappedVolumeLayout,
            expanded: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            if current.identity != expanded.identity
                || current.block_sizes() != expanded.block_sizes()
                || expanded.capacity_bytes() <= current.capacity_bytes()
            {
                return Err(MappedVolumeError::WrongLayout {
                    name: current.identity.name.clone(),
                    reason: "mapped-volume expansion requires the same volume and block sizes at greater capacity"
                        .to_string(),
                });
            }
            let current_device = block_device_number(current.underlying_device_path())?;
            let expanded_device = block_device_number(expanded.underlying_device_path())?;
            let devices = self.inner.all_mappings()?;
            let found = devices
                .iter()
                .find(|device| device.name == current.identity.name)
                .ok_or_else(|| MappedVolumeError::WrongLayout {
                    name: current.identity.name.clone(),
                    reason: "mapped volume does not exist".to_string(),
                })?;
            if found.uuid.as_deref() != Some(current.identity.uuid.as_str()) {
                return Err(MappedVolumeError::ForeignName {
                    name: current.identity.name.clone(),
                    actual_uuid: found.uuid.clone(),
                });
            }
            let name = dm_name(&current.identity)?;
            let id = DevId::Name(name);
            for _ in 0..3 {
                let info = self
                    .inner
                    .dm
                    .device_info(&id)
                    .map_err(|error| kernel_error("inspect mapping before suspend", error))?;
                let active = self
                    .inner
                    .dm
                    .table_status(
                        &id,
                        DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect active table before suspend", error))?
                    .1;
                let inactive = self
                    .inner
                    .dm
                    .table_status(
                        &id,
                        DmOptions::default()
                            .set_flags(DmFlags::DM_STATUS_TABLE | DmFlags::DM_QUERY_INACTIVE_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect inactive table before suspend", error))?
                    .1;
                let suspended = info.flags().contains(DmFlags::DM_SUSPEND);
                let action = classify_expansion(
                    &current.identity.name,
                    &active,
                    &inactive,
                    suspended,
                    SavedLinearLayout {
                        sectors: current.device_mapper_sectors(),
                        underlying_device: current_device,
                    },
                    SavedLinearLayout {
                        sectors: expanded.device_mapper_sectors(),
                        underlying_device: expanded_device,
                    },
                )?;
                if action == ExpansionAction::Finish {
                    verify_mapped_path(expanded, info.device())?;
                    return Ok(MappedVolumePath(expanded.identity.path.clone()));
                }
                if suspended {
                    verify_mapped_path(current, info.device())?;
                    return Ok(MappedVolumePath(current.identity.path.clone()));
                }
                self.inner
                    .dm
                    .device_suspend(&id, DmOptions::default().set_flags(DmFlags::DM_SUSPEND))
                    .map_err(|error| kernel_error("suspend mapped volume", error))?;
            }
            Err(MappedVolumeError::WrongLayout {
                name: current.identity.name.clone(),
                reason: "mapped volume did not reach its suspended state".to_string(),
            })
        }

        /// Activates one exact expanded mapped-volume layout and verifies it.
        pub fn activate_expanded_layout(
            &self,
            current: &MappedVolumeLayout,
            expanded: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            if current.identity != expanded.identity
                || current.block_sizes() != expanded.block_sizes()
                || expanded.capacity_bytes() <= current.capacity_bytes()
            {
                return Err(MappedVolumeError::WrongLayout {
                    name: current.identity.name.clone(),
                    reason: "mapped-volume expansion requires the same volume and block sizes at greater capacity"
                        .to_string(),
                });
            }
            let current_device = block_device_number(current.underlying_device_path())?;
            let expanded_device = block_device_number(expanded.underlying_device_path())?;
            let devices = self.inner.all_mappings()?;
            let found = devices
                .iter()
                .find(|device| device.name == current.identity.name)
                .ok_or_else(|| MappedVolumeError::WrongLayout {
                    name: current.identity.name.clone(),
                    reason: "mapped volume does not exist".to_string(),
                })?;
            if found.uuid.as_deref() != Some(current.identity.uuid.as_str()) {
                return Err(MappedVolumeError::ForeignName {
                    name: current.identity.name.clone(),
                    actual_uuid: found.uuid.clone(),
                });
            }
            let name = dm_name(&current.identity)?;
            let id = DevId::Name(name);

            for _ in 0..4 {
                let info = self
                    .inner
                    .dm
                    .device_info(&id)
                    .map_err(|error| kernel_error("inspect mapping before expansion", error))?;
                let active = self
                    .inner
                    .dm
                    .table_status(
                        &id,
                        DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect active switch table", error))?
                    .1;
                let inactive = self
                    .inner
                    .dm
                    .table_status(
                        &id,
                        DmOptions::default()
                            .set_flags(DmFlags::DM_STATUS_TABLE | DmFlags::DM_QUERY_INACTIVE_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect inactive switch table", error))?
                    .1;
                let suspended = info.flags().contains(DmFlags::DM_SUSPEND);
                let action = classify_expansion(
                    &current.identity.name,
                    &active,
                    &inactive,
                    suspended,
                    SavedLinearLayout {
                        sectors: current.device_mapper_sectors(),
                        underlying_device: current_device,
                    },
                    SavedLinearLayout {
                        sectors: expanded.device_mapper_sectors(),
                        underlying_device: expanded_device,
                    },
                )?;

                match action {
                    ExpansionAction::Finish => {
                        if suspended {
                            self.inner
                                .dm
                                .device_suspend(&id, DmOptions::default())
                                .map_err(|error| {
                                    kernel_error("resume expanded mapped volume", error)
                                })?;
                            continue;
                        }
                        verify_mapped_path(expanded, info.device())?;
                        return Ok(MappedVolumePath(expanded.identity.path.clone()));
                    }
                    ExpansionAction::LoadExpandedTable => {
                        self.inner
                            .dm
                            .table_load(
                                &id,
                                &expected_table(expanded, expanded_device),
                                DmOptions::default(),
                            )
                            .map_err(|error| kernel_error("load expanded linear table", error))?;
                    }
                    ExpansionAction::ActivateExpandedTable => {
                        if !suspended {
                            self.inner
                                .dm
                                .device_suspend(
                                    &id,
                                    DmOptions::default().set_flags(DmFlags::DM_SUSPEND),
                                )
                                .map_err(|error| kernel_error("suspend mapped volume", error))?;
                        }
                        if let Err(error) = self.inner.dm.device_suspend(&id, DmOptions::default())
                        {
                            let _ = self.inner.dm.device_suspend(&id, DmOptions::default());
                            return Err(kernel_error("activate expanded linear table", error));
                        }
                    }
                }
            }
            Err(MappedVolumeError::WrongLayout {
                name: current.identity.name.clone(),
                reason: "expanded mapped-volume layout did not become active".to_string(),
            })
        }

        /// Lists mappings whose exact UUID format proves Mantissa ownership.
        pub fn owned_devices(&self) -> Result<Vec<OwnedMappedVolume>, MappedVolumeError> {
            self.inner.owned_devices()
        }

        /// Removes every owned mapping not named by a saved local attachment.
        pub fn remove_unexpected(
            &self,
            node_id: VolumeNodeId,
            expected: &BTreeSet<ReplicaKey>,
        ) -> Result<(), MappedVolumeError> {
            for device in self.owned_devices()? {
                if device.node_id() == node_id && !expected.contains(&device.key()) {
                    self.inner.remove_owned(&device)?;
                }
            }
            Ok(())
        }

        /// Clears the volume mapping before shutdown can release its backing device.
        /// The mapping keeps its UUID when its name changes.
        pub fn remove(
            &self,
            node_id: VolumeNodeId,
            key: ReplicaKey,
        ) -> Result<(), MappedVolumeError> {
            let identity = MappedVolumeIdentity::new(node_id, key)?;
            let name = dm_name(&identity)?;
            let uuid = dm_uuid(&identity)?;

            let named = self.inner.device_info_if_present(
                &DevId::Name(name),
                "inspect mapping name before removal",
            )?;
            if let Some(named) = named
                && named.uuid() != Some(uuid)
            {
                return Err(MappedVolumeError::ForeignName {
                    name: name.to_string(),
                    actual_uuid: named.uuid().map(ToString::to_string),
                });
            }

            self.inner.remove_by_uuid(uuid)?;
            let remaining = self
                .inner
                .device_info_if_present(&DevId::Uuid(uuid), "confirm mapping removal")?;
            if remaining.is_some() {
                return Err(MappedVolumeError::WrongLayout {
                    name: name.to_string(),
                    reason: "owned mapping still exists after removal".to_string(),
                });
            }

            Ok(())
        }

        /// Replaces one mapping over a stopped device with immediate I/O errors.
        ///
        /// This is used only after durable attachment cleanup has begun and no
        /// userspace driver remains to answer the final ext4 unmount flush.
        /// Exact name, UUID, and device-number checks prevent changing a
        /// foreign or replaced mapping.
        pub fn fail_io_for_cleanup(
            &self,
            node_id: VolumeNodeId,
            key: ReplicaKey,
            candidates: &[MappedVolumeLayout],
        ) -> Result<(), MappedVolumeError> {
            if candidates
                .iter()
                .any(|layout| layout.node_id() != node_id || layout.key() != key)
            {
                return Err(MappedVolumeError::InvalidIdentity {
                    reason: "failed-I/O cleanup mixes volume nodes or generations".to_string(),
                });
            }
            let identity = MappedVolumeIdentity::new(node_id, key)?;
            let devices = self.inner.all_mappings()?;
            let Some(named) = devices.iter().find(|device| device.name == identity.name) else {
                return Ok(());
            };
            if named.uuid.as_deref() != Some(identity.uuid.as_str()) {
                return Err(MappedVolumeError::ForeignName {
                    name: identity.name,
                    actual_uuid: named.uuid.clone(),
                });
            }
            if candidates.is_empty() {
                return Err(MappedVolumeError::InvalidIdentity {
                    reason: "failed-I/O cleanup has no saved layout for an existing mapping"
                        .to_string(),
                });
            }
            let Some(owned) = self
                .owned_devices()?
                .into_iter()
                .find(|device| device.node_id() == node_id && device.key() == key)
            else {
                return Ok(());
            };
            self.inner.fail_owned_io(&owned, candidates)
        }

        /// Returns whether any active or inactive mapping references a block device.
        pub fn underlying_device_is_referenced(
            &self,
            path: &Path,
        ) -> Result<bool, MappedVolumeError> {
            let expected = block_device_number(path)?;
            for device in self.inner.all_mappings()? {
                let name = DmName::new(&device.name)
                    .map_err(|error| kernel_error("validate mapping name", error))?;
                let id = DevId::Name(name);
                let active = self
                    .inner
                    .dm
                    .table_deps(&id, DmOptions::default())
                    .map_err(|error| kernel_error("inspect active dependencies", error))?;
                let inactive = self
                    .inner
                    .dm
                    .table_deps(
                        &id,
                        DmOptions::default().set_flags(DmFlags::DM_QUERY_INACTIVE_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect inactive dependencies", error))?;
                if active
                    .into_iter()
                    .chain(inactive)
                    .map(block_number)
                    .any(|device| device == expected)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        /// Checks one found mapping against all exact identity and table rules.
        fn inspect_existing(
            &self,
            layout: &MappedVolumeLayout,
            underlying_device: BlockDeviceNumber,
        ) -> Result<ExistingMapping, MappedVolumeError> {
            let devices = self.inner.all_mappings()?;
            let named = devices
                .iter()
                .find(|device| device.name == layout.identity.name);
            if let Some(named) = named
                && named.uuid.as_deref() != Some(layout.identity.uuid.as_str())
            {
                return Err(MappedVolumeError::ForeignName {
                    name: layout.identity.name.clone(),
                    actual_uuid: named.uuid.clone(),
                });
            }
            let matching_uuid = devices
                .iter()
                .filter(|device| device.uuid.as_deref() == Some(layout.identity.uuid.as_str()))
                .collect::<Vec<_>>();
            if matching_uuid.len() > 1 {
                return Err(MappedVolumeError::DuplicateUuid {
                    uuid: layout.identity.uuid.clone(),
                    count: matching_uuid.len(),
                });
            }
            let Some(found) = matching_uuid.first().copied() else {
                return Ok(ExistingMapping::Absent);
            };
            if found.name != layout.identity.name {
                return Err(MappedVolumeError::WrongName {
                    uuid: layout.identity.uuid.clone(),
                    actual_name: found.name.clone(),
                });
            }
            let name = DmName::new(&found.name)
                .map_err(|error| kernel_error("validate mapping name", error))?;
            let id = DevId::Name(name);
            let active = self
                .inner
                .dm
                .table_status(
                    &id,
                    DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                )
                .map_err(|error| kernel_error("inspect active table", error))?
                .1;
            let inactive = self
                .inner
                .dm
                .table_status(
                    &id,
                    DmOptions::default()
                        .set_flags(DmFlags::DM_STATUS_TABLE | DmFlags::DM_QUERY_INACTIVE_TABLE),
                )
                .map_err(|error| kernel_error("inspect inactive table", error))?
                .1;
            let suspended = found.info.flags().contains(DmFlags::DM_SUSPEND);
            match (active.is_empty(), inactive.is_empty(), suspended) {
                (true, true, _) => Ok(ExistingMapping::Empty),
                (true, false, _) => {
                    validate_linear_table(
                        &found.name,
                        &inactive,
                        layout.device_mapper_sectors(),
                        underlying_device,
                    )?;
                    Ok(ExistingMapping::Inactive)
                }
                (false, true, false) => {
                    validate_linear_table(
                        &found.name,
                        &active,
                        layout.device_mapper_sectors(),
                        underlying_device,
                    )?;
                    Ok(ExistingMapping::Exact {
                        info: found.info.clone(),
                    })
                }
                _ => Err(MappedVolumeError::WrongLayout {
                    name: found.name.clone(),
                    reason: format!(
                        "active_targets={}, inactive_targets={}, suspended={suspended}",
                        active.len(),
                        inactive.len()
                    ),
                }),
            }
        }
    }

    /// Kernel identity fields read for one mapping name.
    struct KernelMapping {
        name: String,
        uuid: Option<String>,
        info: DeviceInfo,
    }

    impl LinuxMappedVolumeSystem {
        /// Reads each listed identity and skips mappings removed between the two kernel calls.
        fn all_mappings(&self) -> Result<Vec<KernelMapping>, MappedVolumeError> {
            let listed = self
                .dm
                .list_devices()
                .map_err(|error| kernel_error("list devices", error))?;
            let mut devices = Vec::with_capacity(listed.len());
            for (name, _, _) in listed {
                let Some(info) = self.device_info_if_present(
                    &DevId::Name(name.as_ref()),
                    "inspect device identity",
                )?
                else {
                    continue;
                };
                devices.push(KernelMapping {
                    name: name.to_string(),
                    uuid: info.uuid().map(ToString::to_string),
                    info,
                });
            }
            Ok(devices)
        }

        /// Distinguishes a mapping that disappeared from a failed identity check.
        fn device_info_if_present(
            &self,
            id: &DevId<'_>,
            operation: &'static str,
        ) -> Result<Option<DeviceInfo>, MappedVolumeError> {
            match self.dm.device_info(id) {
                Ok(info) => Ok(Some(info)),
                Err(error) if mapping_disappeared(&error) => Ok(None),
                Err(error) => Err(kernel_error(operation, error)),
            }
        }

        /// Lists owned mappings and all devices referenced by their tables.
        fn owned_devices(&self) -> Result<Vec<OwnedMappedVolume>, MappedVolumeError> {
            let mut owned = Vec::new();
            for device in self.all_mappings()? {
                let Some(uuid) = device.uuid.as_deref() else {
                    continue;
                };
                let Some(identity) = MappedVolumeIdentity::from_uuid(uuid) else {
                    continue;
                };
                let name = DmName::new(&device.name)
                    .map_err(|error| kernel_error("validate owned mapping name", error))?;
                let id = DevId::Name(name);
                let active = self
                    .dm
                    .table_deps(&id, DmOptions::default())
                    .map_err(|error| kernel_error("inspect owned active dependencies", error))?;
                let inactive = self
                    .dm
                    .table_deps(
                        &id,
                        DmOptions::default().set_flags(DmFlags::DM_QUERY_INACTIVE_TABLE),
                    )
                    .map_err(|error| kernel_error("inspect owned inactive dependencies", error))?;
                let underlying_device_numbers = active
                    .into_iter()
                    .chain(inactive)
                    .map(block_number)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                owned.push(OwnedMappedVolume {
                    node_id: identity.node_id,
                    key: identity.key,
                    name: device.name,
                    uuid: uuid.to_string(),
                    device_number: block_number(device.info.device()),
                    underlying_device_numbers,
                });
            }

            owned.sort_by(|left, right| {
                left.node_id
                    .cmp(&right.node_id)
                    .then_with(|| left.key.cmp(&right.key))
                    .then_with(|| left.name.cmp(&right.name))
            });

            Ok(owned)
        }

        /// Removes a leftover mapping only if it still matches the discovered device.
        fn remove_owned(&self, expected: &OwnedMappedVolume) -> Result<(), MappedVolumeError> {
            let name = DmName::new(expected.name())
                .map_err(|error| kernel_error("validate removal name", error))?;
            let Some(info) =
                self.device_info_if_present(&DevId::Name(name), "inspect mapping before removal")?
            else {
                return Ok(());
            };

            let uuid = DmUuid::new(expected.uuid())
                .map_err(|error| kernel_error("validate removal UUID", error))?;
            let same_uuid = info.uuid() == Some(uuid);
            let same_device_number = block_number(info.device()) == expected.device_number();
            if !same_uuid || !same_device_number {
                return Err(MappedVolumeError::WrongLayout {
                    name: expected.name.clone(),
                    reason: "mapping identity changed before removal".to_string(),
                });
            }

            self.remove_by_uuid(uuid)
        }

        /// Removes the owned UUID so reusing the mapping name cannot redirect removal.
        fn remove_by_uuid(&self, uuid: &DmUuid) -> Result<(), MappedVolumeError> {
            match self
                .dm
                .device_remove(&DevId::Uuid(uuid), DmOptions::default())
            {
                Ok(_) => Ok(()),
                Err(error) if mapping_disappeared(&error) => Ok(()),
                Err(error) => Err(kernel_error("remove mapped volume", error)),
            }
        }

        /// Atomically replaces one still-identical owned table with `error`.
        fn fail_owned_io(
            &self,
            expected: &OwnedMappedVolume,
            candidates: &[MappedVolumeLayout],
        ) -> Result<(), MappedVolumeError> {
            let name = DmName::new(expected.name())
                .map_err(|error| kernel_error("validate failed-I/O mapping name", error))?;
            let id = DevId::Name(name);
            let info = self
                .dm
                .device_info(&id)
                .map_err(|error| kernel_error("inspect mapping before failing I/O", error))?;
            if info.uuid().map(ToString::to_string).as_deref() != Some(expected.uuid())
                || block_number(info.device()) != expected.device_number()
            {
                return Err(MappedVolumeError::WrongLayout {
                    name: expected.name.clone(),
                    reason: "mapping identity changed before failing I/O".to_string(),
                });
            }
            let active = self
                .dm
                .table_status(
                    &id,
                    DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                )
                .map_err(|error| kernel_error("inspect table before failing I/O", error))?
                .1;
            if active.is_empty() {
                return Ok(());
            }
            let inactive = self
                .dm
                .table_status(
                    &id,
                    DmOptions::default()
                        .set_flags(DmFlags::DM_STATUS_TABLE | DmFlags::DM_QUERY_INACTIVE_TABLE),
                )
                .map_err(|error| kernel_error("inspect inactive table before failing I/O", error))?
                .1;
            let [target] = active.as_slice() else {
                return Err(MappedVolumeError::WrongLayout {
                    name: expected.name.clone(),
                    reason: format!("cleanup expected one active target, found {}", active.len()),
                });
            };
            if target.0 != 0 || target.1 == 0 {
                return Err(MappedVolumeError::WrongLayout {
                    name: expected.name.clone(),
                    reason: format!(
                        "cleanup found active target at sector {} with length {}",
                        target.0, target.1
                    ),
                });
            }
            let suspended = info.flags().contains(DmFlags::DM_SUSPEND);
            let candidate_sectors = candidates
                .iter()
                .map(MappedVolumeLayout::device_mapper_sectors)
                .collect::<BTreeSet<_>>();
            if target.2 == "error"
                && target.3.is_empty()
                && inactive.is_empty()
                && candidate_sectors.contains(&target.1)
                && !suspended
            {
                return Ok(());
            }
            let saved = candidates
                .iter()
                .map(|layout| {
                    Ok(SavedLinearLayout {
                        sectors: layout.device_mapper_sectors(),
                        underlying_device: block_device_number(layout.underlying_device_path())?,
                    })
                })
                .collect::<Result<Vec<_>, MappedVolumeError>>()?;
            select_saved_linear_layout(expected.name(), &active, &inactive, &saved)?;
            self.dm
                .table_load(
                    &id,
                    &[(0, target.1, "error".to_string(), String::new())],
                    DmOptions::default(),
                )
                .map_err(|error| kernel_error("load failed-I/O table", error))?;
            if !suspended {
                self.dm
                    .device_suspend(
                        &id,
                        DmOptions::default().set_flags(
                            DmFlags::DM_SUSPEND | DmFlags::DM_NOFLUSH | DmFlags::DM_SKIP_LOCKFS,
                        ),
                    )
                    .map_err(|error| kernel_error("suspend failed mapped device", error))?;
            }
            self.dm
                .device_suspend(&id, DmOptions::default())
                .map_err(|error| kernel_error("activate failed-I/O table", error))?;
            let active = self
                .dm
                .table_status(
                    &id,
                    DmOptions::default().set_flags(DmFlags::DM_STATUS_TABLE),
                )
                .map_err(|error| kernel_error("verify failed-I/O table", error))?
                .1;
            if active != vec![(0, target.1, "error".to_string(), String::new())] {
                return Err(MappedVolumeError::WrongLayout {
                    name: expected.name.clone(),
                    reason: "failed-I/O table did not become active".to_string(),
                });
            }
            Ok(())
        }
    }

    /// Returns the raw one-target table loaded for a new mapping.
    fn expected_table(
        layout: &MappedVolumeLayout,
        underlying_device: BlockDeviceNumber,
    ) -> Vec<RawTarget> {
        vec![(
            0,
            layout.device_mapper_sectors(),
            "linear".to_string(),
            format!("{underlying_device} 0"),
        )]
    }

    /// Converts one checked identity to the dependency's borrowed name type.
    fn dm_name(identity: &MappedVolumeIdentity) -> Result<&DmName, MappedVolumeError> {
        DmName::new(&identity.name)
            .map_err(|error| kernel_error("validate deterministic name", error))
    }

    /// Converts one checked identity to the dependency's borrowed UUID type.
    fn dm_uuid(identity: &MappedVolumeIdentity) -> Result<&DmUuid, MappedVolumeError> {
        DmUuid::new(&identity.uuid)
            .map_err(|error| kernel_error("validate deterministic UUID", error))
    }

    /// Reads a block path's stable kernel number.
    fn block_device_number(path: &Path) -> Result<BlockDeviceNumber, MappedVolumeError> {
        let metadata = fs::metadata(path).map_err(|error| MappedVolumeError::BlockDevice {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
        if !metadata.file_type().is_block_device() {
            return Err(MappedVolumeError::BlockDevice {
                path: path.to_path_buf(),
                message: "path is not a block device".to_string(),
            });
        }
        let major =
            u32::try_from(major(metadata.rdev())).map_err(|_| MappedVolumeError::BlockDevice {
                path: path.to_path_buf(),
                message: "major number exceeds u32".to_string(),
            })?;
        let minor =
            u32::try_from(minor(metadata.rdev())).map_err(|_| MappedVolumeError::BlockDevice {
                path: path.to_path_buf(),
                message: "minor number exceeds u32".to_string(),
            })?;
        Ok(BlockDeviceNumber::new(major, minor))
    }

    /// Verifies the stable path, size, and inherited block sizes after activation.
    fn verify_mapped_path(
        layout: &MappedVolumeLayout,
        expected_device: Device,
    ) -> Result<(), MappedVolumeError> {
        let actual = block_device_number(&layout.identity.path)?;
        let expected = block_number(expected_device);
        if actual != expected {
            return Err(MappedVolumeError::BlockDevice {
                path: layout.identity.path.clone(),
                message: format!("device number is {actual}, expected {expected}"),
            });
        }
        let sysfs = PathBuf::from("/sys/dev/block").join(actual.to_string());
        let capacity_sectors = read_u64(&sysfs.join("size"))?;
        let capacity_bytes = capacity_sectors
            .checked_mul(super::DEVICE_MAPPER_SECTOR_BYTES)
            .ok_or_else(|| MappedVolumeError::BlockDevice {
                path: layout.identity.path.clone(),
                message: "kernel capacity overflows u64 bytes".to_string(),
            })?;
        if capacity_bytes != layout.capacity_bytes() {
            return Err(MappedVolumeError::BlockDevice {
                path: layout.identity.path.clone(),
                message: format!(
                    "capacity is {capacity_bytes} bytes, expected {}",
                    layout.capacity_bytes()
                ),
            });
        }
        let expected_sizes = layout.block_sizes();
        check_u32(
            &sysfs.join("queue/logical_block_size"),
            expected_sizes.logical_sector().bytes(),
        )?;
        check_u32(
            &sysfs.join("queue/physical_block_size"),
            expected_sizes.physical_block().bytes(),
        )?;
        check_u32(
            &sysfs.join("queue/minimum_io_size"),
            expected_sizes.minimum_io().bytes(),
        )?;
        Ok(())
    }

    /// Reads one decimal sysfs value with its path in any error.
    fn read_u64(path: &Path) -> Result<u64, MappedVolumeError> {
        let value = fs::read_to_string(path).map_err(|error| MappedVolumeError::BlockDevice {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
        value
            .trim()
            .parse::<u64>()
            .map_err(|error| MappedVolumeError::BlockDevice {
                path: path.to_path_buf(),
                message: format!("invalid decimal value: {error}"),
            })
    }

    /// Checks one inherited queue limit exposed by the mapped device.
    fn check_u32(path: &Path, expected: u32) -> Result<(), MappedVolumeError> {
        let actual = read_u64(path)?;
        if actual != u64::from(expected) {
            return Err(MappedVolumeError::BlockDevice {
                path: path.to_path_buf(),
                message: format!("value is {actual}, expected {expected}"),
            });
        }
        Ok(())
    }

    /// Converts the dependency's device number into Mantissa's private type.
    const fn block_number(device: Device) -> BlockDeviceNumber {
        BlockDeviceNumber::new(device.major, device.minor)
    }

    /// Recognizes the kernel's missing-device result during a lookup or removal.
    fn mapping_disappeared(error: &DmError) -> bool {
        match error {
            DmError::Core(DmCoreError::Ioctl(_, _, _, errno)) => **errno as i32 == libc::ENXIO,
            _ => false,
        }
    }

    /// Removes dependency error types from the public crate boundary.
    fn kernel_error(operation: &'static str, error: impl std::fmt::Display) -> MappedVolumeError {
        MappedVolumeError::Kernel {
            operation,
            message: error.to_string(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Forces the inventory race by removing a mapping after listing it and before inspection.
        #[test]
        #[ignore = "requires root and Linux device-mapper"]
        fn listed_mapping_can_disappear_before_identity_lookup() {
            let system = MappedVolumeSystem::new().expect("open device-mapper");
            let dm = &system.inner.dm;
            let name = format!("mantissa-test-{}", uuid::Uuid::new_v4().simple());
            let name = DmName::new(&name).expect("valid test mapping name");
            dm.device_create(name, None, DmOptions::default())
                .expect("create empty test mapping");

            // Keep the kernel listing, then remove the mapping before looking up its identity.
            let listed = dm.list_devices();
            dm.device_remove(&DevId::Name(name), DmOptions::default())
                .expect("remove test mapping before inspection");

            let (listed_name, _, _) = listed
                .expect("list mappings before removal")
                .into_iter()
                .find(|(listed_name, _, _)| {
                    let listed_name: &DmName = listed_name.as_ref();
                    listed_name == name
                })
                .expect("test mapping was in the kernel list");

            // A name from the stale listing should now produce an absent device, with no error.
            let info = system
                .inner
                .device_info_if_present(&DevId::Name(listed_name.as_ref()), "inspect test mapping")
                .expect("removal during inventory is harmless");
            assert!(info.is_none(), "removed mapping must be absent");
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::{
        MappedVolumeError, MappedVolumeLayout, MappedVolumePath, OwnedMappedVolume, Path,
        ReplicaKey, VolumeNodeId,
    };

    /// Unsupported-platform placeholder preserving the portable crate API.
    #[derive(Clone, Debug)]
    pub struct MappedVolumeSystem;

    impl MappedVolumeSystem {
        /// Reports that Linux device-mapper is unavailable.
        pub fn new() -> Result<Self, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn require_features(&self) -> Result<(), MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn create_or_verify(
            &self,
            _layout: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn inspect(
            &self,
            _layout: &MappedVolumeLayout,
        ) -> Result<Option<MappedVolumePath>, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn active_layout(
            &self,
            _candidates: &[MappedVolumeLayout],
        ) -> Result<Option<usize>, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn resume_exact(
            &self,
            _layout: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn suspend_for_expansion(
            &self,
            _current: &MappedVolumeLayout,
            _expanded: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn activate_expanded_layout(
            &self,
            _current: &MappedVolumeLayout,
            _expanded: &MappedVolumeLayout,
        ) -> Result<MappedVolumePath, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn owned_devices(&self) -> Result<Vec<OwnedMappedVolume>, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn remove_unexpected(
            &self,
            _node_id: VolumeNodeId,
            _expected: &std::collections::BTreeSet<ReplicaKey>,
        ) -> Result<(), MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn remove(
            &self,
            _node_id: VolumeNodeId,
            _key: ReplicaKey,
        ) -> Result<(), MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn fail_io_for_cleanup(
            &self,
            _node_id: VolumeNodeId,
            _key: ReplicaKey,
            _candidates: &[MappedVolumeLayout],
        ) -> Result<(), MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }

        /// Reports that Linux device-mapper is unavailable.
        pub fn underlying_device_is_referenced(
            &self,
            _path: &Path,
        ) -> Result<bool, MappedVolumeError> {
            Err(MappedVolumeError::UnsupportedPlatform)
        }
    }
}

pub use platform::MappedVolumeSystem;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VolumeBlockSizes;

    /// Returns the local node encoded in deterministic test mappings.
    fn node_id() -> VolumeNodeId {
        VolumeNodeId::new(Uuid::from_u128(0x87654321_4321_8765_abcd_ef0123456789))
            .expect("non-zero volume node ID")
    }

    /// Creates one checked descriptor for identity and table tests.
    fn descriptor(generation: u64) -> VolumeDescriptor {
        VolumeDescriptor::new(
            VolumeId::new(Uuid::from_u128(0x12345678_1234_5678_9abc_def012345678))
                .expect("non-zero volume ID"),
            VolumeGeneration::new(generation).expect("non-zero generation"),
            10 * 1024 * 1024,
            VolumeBlockSizes::supported(),
        )
        .expect("valid descriptor")
    }

    #[test]
    fn identity_is_deterministic_and_parseable() {
        let layout = MappedVolumeLayout::new(node_id(), &descriptor(7), "/dev/ublkb42")
            .expect("valid mapped layout");
        assert_eq!(
            layout.identity.name,
            "mantissa-rv-8765432143218765abcdef0123456789-12345678123456789abcdef012345678-g7"
        );
        assert_eq!(
            layout.identity.uuid,
            "MANTISSA-RV-8765432143218765abcdef0123456789-V12345678123456789abcdef012345678-G7"
        );
        assert_eq!(
            layout.expected_path(),
            Path::new(
                "/dev/mapper/mantissa-rv-8765432143218765abcdef0123456789-12345678123456789abcdef012345678-g7"
            )
        );
        assert_eq!(
            MappedVolumeIdentity::from_uuid(&layout.identity.uuid),
            Some(layout.identity)
        );
    }

    #[test]
    fn identity_is_scoped_to_one_local_volume_node() {
        let first = MappedVolumeLayout::new(node_id(), &descriptor(7), "/dev/ublkb42")
            .expect("first node mapping");
        let second_node =
            VolumeNodeId::new(Uuid::from_u128(0x11111111_2222_3333_4444_555555555555))
                .expect("second non-zero volume node ID");
        let second = MappedVolumeLayout::new(second_node, &descriptor(7), "/dev/ublkb42")
            .expect("second node mapping");

        assert_eq!(first.key(), second.key());
        assert_ne!(first.expected_path(), second.expected_path());
        assert_ne!(first.identity.uuid, second.identity.uuid);
        assert_eq!(
            MappedVolumeIdentity::from_uuid(&second.identity.uuid),
            Some(second.identity)
        );
    }

    #[test]
    fn maximum_generation_fits_kernel_identity_limits() {
        let layout = MappedVolumeLayout::new(node_id(), &descriptor(u64::MAX), "/dev/ublkb42")
            .expect("maximum generation fits");
        assert!(layout.identity.name.len() <= DEVICE_MAPPER_NAME_MAX_BYTES);
        assert!(layout.identity.uuid.len() <= DEVICE_MAPPER_UUID_MAX_BYTES);
    }

    #[test]
    fn foreign_uuid_formats_are_not_owned() {
        assert!(MappedVolumeIdentity::from_uuid("foreign").is_none());
        assert!(
            MappedVolumeIdentity::from_uuid(
                "MANTISSA-RV-8765432143218765abcdef0123456789-V12345678123456789abcdef012345678-G0"
            )
            .is_none()
        );
        assert!(
            MappedVolumeIdentity::from_uuid(
                "MANTISSA-RV-8765432143218765abcdef0123456789-V12345678123456789ABCDEF012345678-G1"
            )
            .is_none()
        );
    }

    #[test]
    fn exact_linear_table_is_required() {
        let underlying_device = BlockDeviceNumber::new(259, 17);
        let exact = vec![(0, 2048, "linear".to_string(), "259:17 0".to_string())];
        validate_linear_table("test", &exact, 2048, underlying_device).expect("exact table");

        for wrong in [
            vec![],
            vec![(1, 2048, "linear".to_string(), "259:17 0".to_string())],
            vec![(0, 1024, "linear".to_string(), "259:17 0".to_string())],
            vec![(0, 2048, "error".to_string(), String::new())],
            vec![(0, 2048, "linear".to_string(), "259:18 0".to_string())],
            vec![(0, 2048, "linear".to_string(), "259:17 1".to_string())],
            vec![(0, 2048, "linear".to_string(), "259:17 0 extra".to_string())],
        ] {
            assert!(validate_linear_table("test", &wrong, 2048, underlying_device).is_err());
        }
    }

    /// Builds the exact raw table row used by the pure recovery-state tests.
    fn linear_table(sectors: u64, underlying_device: BlockDeviceNumber) -> Vec<RawTarget> {
        vec![(
            0,
            sectors,
            "linear".to_string(),
            format!("{underlying_device} 0"),
        )]
    }

    /// Restores either side of the atomic table activation without guessing.
    #[test]
    fn saved_layout_selection_accepts_every_interrupted_switch_boundary() {
        let old = SavedLinearLayout {
            sectors: 2048,
            underlying_device: BlockDeviceNumber::new(259, 17),
        };
        let expanded = SavedLinearLayout {
            sectors: 4096,
            underlying_device: BlockDeviceNumber::new(259, 18),
        };
        let candidates = [old, expanded];

        assert_eq!(
            select_saved_linear_layout(
                "test",
                &linear_table(old.sectors, old.underlying_device),
                &linear_table(expanded.sectors, expanded.underlying_device),
                &candidates,
            )
            .expect("old active table and pending expanded table are recoverable"),
            0
        );
        assert_eq!(
            select_saved_linear_layout(
                "test",
                &linear_table(expanded.sectors, expanded.underlying_device),
                &[],
                &candidates,
            )
            .expect("expanded active table is recoverable"),
            1
        );
    }

    /// Rejects kernel tables that cannot be tied to one exact saved device.
    #[test]
    fn saved_layout_selection_rejects_unknown_or_ambiguous_tables() {
        let old = SavedLinearLayout {
            sectors: 2048,
            underlying_device: BlockDeviceNumber::new(259, 17),
        };
        let expanded = SavedLinearLayout {
            sectors: 4096,
            underlying_device: BlockDeviceNumber::new(259, 18),
        };
        let unknown = SavedLinearLayout {
            sectors: 8192,
            underlying_device: BlockDeviceNumber::new(259, 19),
        };

        assert!(
            select_saved_linear_layout(
                "test",
                &linear_table(unknown.sectors, unknown.underlying_device),
                &[],
                &[old, expanded],
            )
            .is_err()
        );
        assert!(
            select_saved_linear_layout(
                "test",
                &linear_table(expanded.sectors, expanded.underlying_device),
                &linear_table(old.sectors, old.underlying_device),
                &[old, expanded],
            )
            .is_err(),
            "startup must reject a smaller inactive table behind an expanded active table"
        );
        assert!(
            select_saved_linear_layout(
                "test",
                &linear_table(old.sectors, old.underlying_device),
                &linear_table(unknown.sectors, unknown.underlying_device),
                &[old, expanded],
            )
            .is_err()
        );
        assert!(
            select_saved_linear_layout(
                "test",
                &linear_table(old.sectors, old.underlying_device),
                &[],
                &[old, old],
            )
            .is_err()
        );
    }

    /// Accepts only the three states produced by monotonic mapped-volume expansion.
    #[test]
    fn expansion_classification_is_retryable_and_fail_closed() {
        let old = SavedLinearLayout {
            sectors: 2048,
            underlying_device: BlockDeviceNumber::new(259, 17),
        };
        let expanded = SavedLinearLayout {
            sectors: 4096,
            underlying_device: BlockDeviceNumber::new(259, 18),
        };
        let old_table = linear_table(old.sectors, old.underlying_device);
        let expanded_table = linear_table(expanded.sectors, expanded.underlying_device);

        assert_eq!(
            classify_expansion("test", &old_table, &[], false, old, expanded)
                .expect("initial state is valid"),
            ExpansionAction::LoadExpandedTable
        );
        for suspended in [false, true] {
            assert_eq!(
                classify_expansion(
                    "test",
                    &old_table,
                    &expanded_table,
                    suspended,
                    old,
                    expanded,
                )
                .expect("loaded expanded table is valid"),
                ExpansionAction::ActivateExpandedTable
            );
            assert_eq!(
                classify_expansion("test", &expanded_table, &[], suspended, old, expanded,)
                    .expect("activated expanded table is valid"),
                ExpansionAction::Finish
            );
        }

        assert_eq!(
            classify_expansion("test", &old_table, &[], true, old, expanded)
                .expect("a suspended old table is retryable"),
            ExpansionAction::LoadExpandedTable
        );
        assert!(
            classify_expansion("test", &expanded_table, &old_table, false, old, expanded,).is_err()
        );
    }

    #[test]
    fn capacity_must_use_whole_device_mapper_sectors() {
        let invalid = VolumeDescriptor::new(
            VolumeId::new(Uuid::from_u128(1)).expect("non-zero volume ID"),
            VolumeGeneration::new(1).expect("non-zero generation"),
            4097,
            VolumeBlockSizes::supported(),
        );
        assert!(
            invalid.is_err(),
            "descriptor rejects this before mapper layout"
        );
    }
}
