use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

/// Source process settings stay independent of per-workload overrides and decrypted environment.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ImageConfiguration {
    #[serde(deserialize_with = "nullable_default")]
    pub entrypoint: Vec<String>,
    #[serde(deserialize_with = "nullable_default")]
    pub cmd: Vec<String>,
    #[serde(deserialize_with = "nullable_default")]
    pub env: Vec<String>,
    #[serde(deserialize_with = "nullable_default")]
    pub user: String,
    #[serde(deserialize_with = "nullable_default")]
    pub working_dir: String,
    #[serde(deserialize_with = "nullable_default")]
    pub stop_signal: String,
    #[serde(deserialize_with = "nullable_default")]
    pub volumes: BTreeMap<String, serde_json::Value>,
    pub healthcheck: Option<serde_json::Value>,
}

/// Docker image configurations use both null and absent fields for empty process defaults.
fn nullable_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Resolved image defaults can be reused by each private disk copy without workload secrets.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ImageProcess {
    pub entrypoint: Vec<String>,
    pub command: Vec<String>,
    pub env: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    pub supplementary_gids: Vec<u32>,
    pub working_directory: String,
    pub stop_signal: i32,
    pub declared_volumes: Vec<String>,
}

impl ImageConfiguration {
    /// Rejects image behaviors which the guest cannot implement instead of silently dropping them.
    pub fn validate_microvm(&self) -> Result<()> {
        ensure!(
            self.healthcheck.as_ref().is_none_or(|value| value
                .get("Test")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|test| test.len() == 1 && test[0].as_str() == Some("NONE"))),
            "image health checks are not supported by microVM execution"
        );
        ensure!(
            self.working_dir.is_empty() || Path::new(&self.working_dir).is_absolute(),
            "image working directory must be absolute"
        );
        stop_signal(&self.stop_signal)?;

        Ok(())
    }

    /// Resolves image users from the extracted tree while the worker is still isolated.
    pub(crate) fn resolve(&self, root: &Path) -> Result<ImageProcess> {
        self.validate_microvm()?;

        let (user, explicit_group) = self
            .user
            .split_once(':')
            .map_or((self.user.as_str(), None), |(user, group)| {
                (user, Some(group))
            });
        let user = if user.is_empty() { "0" } else { user };

        let passwd = read_accounts(root, "etc/passwd")?;
        let groups = read_accounts(root, "etc/group")?;
        let numeric_uid = numeric_id(user)?;
        let record = passwd
            .lines()
            .filter_map(passwd_entry)
            .find(|(name, uid, _)| numeric_uid.map_or(*name == user, |expected| *uid == expected));
        let uid = record
            .map(|(_, uid, _)| uid)
            .or(numeric_uid)
            .context("named image user is missing from passwd")?;

        let mut gid = record.map_or(0, |(_, _, gid)| gid);
        let mut supplementary = BTreeSet::new();

        if let Some(group) = explicit_group {
            gid = numeric_id(group)?
                .or_else(|| {
                    groups
                        .lines()
                        .filter_map(group_entry)
                        .find_map(|(name, gid, _)| (name == group).then_some(gid))
                })
                .context("named image group is missing from group")?;
        } else if let Some((name, _, _)) = record {
            for (_, gid, members) in groups.lines().filter_map(group_entry) {
                if members.split(',').any(|member| member == name) {
                    supplementary.insert(gid);
                }
            }
        }

        supplementary.remove(&gid);
        ensure!(
            supplementary.len() <= 65_536,
            "image supplementary group limit"
        );

        Ok(ImageProcess {
            entrypoint: self.entrypoint.clone(),
            command: self.cmd.clone(),
            env: self.env.clone(),
            uid,
            gid,
            supplementary_gids: supplementary.into_iter().collect(),
            working_directory: if self.working_dir.is_empty() {
                "/".into()
            } else {
                self.working_dir.clone()
            },
            stop_signal: stop_signal(&self.stop_signal)?,
            declared_volumes: self.volumes.keys().cloned().collect(),
        })
    }
}

/// Numeric user and group selections must fit Linux IDs and exclude the reserved value 4294967295.
fn numeric_id(value: &str) -> Result<Option<u32>> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }

    let id: u32 = value
        .parse()
        .context("image user or group ID exceeds Linux capacity")?;
    ensure!(
        id != u32::MAX,
        "image user or group ID uses the reserved Linux value 4294967295"
    );

    Ok(Some(id))
}

/// Skips malformed passwd rows so unrelated invalid accounts cannot change container user lookup.
fn passwd_entry(line: &str) -> Option<(&str, u32, u32)> {
    let mut fields = line.split(':');
    let name = fields.next()?;
    fields.next()?;
    let uid: u32 = fields.next()?.parse().ok()?;
    let gid: u32 = fields.next()?.parse().ok()?;

    (!name.is_empty() && uid != u32::MAX && gid != u32::MAX).then_some((name, uid, gid))
}

/// Keeps named group and supplementary membership lookup on the image's valid account rows.
fn group_entry(line: &str) -> Option<(&str, u32, &str)> {
    let mut fields = line.split(':');
    let name = fields.next()?;
    fields.next()?;
    let gid: u32 = fields.next()?.parse().ok()?;
    let members = fields.next()?;

    (!name.is_empty() && gid != u32::MAX).then_some((name, gid, members))
}

impl ImageProcess {
    /// Matches Docker Cmd overrides while preserving the source image's entrypoint.
    pub fn arguments(&self, command: &[String]) -> Result<Vec<String>> {
        let arguments: Vec<_> = self
            .entrypoint
            .iter()
            .chain(if command.is_empty() {
                self.command.as_slice()
            } else {
                command
            })
            .cloned()
            .collect();

        ensure!(!arguments.is_empty(), "image has no process command");

        Ok(arguments)
    }

    /// Applies the last override for each environment name without retaining duplicate definitions.
    pub fn environment(&self, overrides: &[String]) -> Result<Vec<String>> {
        let mut environment = BTreeMap::new();

        for variable in self.env.iter().chain(overrides) {
            let (name, value) = variable
                .split_once('=')
                .context("image environment entry requires a name and value")?;
            ensure!(
                !name.is_empty() && !name.contains('\0') && !value.contains('\0'),
                "invalid image environment entry"
            );

            environment.insert(name, value);
        }

        Ok(environment
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect())
    }
}

/// Reads account data with guest-root path semantics, including absolute symlinks inside the image.
#[cfg(target_os = "linux")]
fn read_accounts(root: &Path, name: &str) -> Result<String> {
    use std::os::fd::{AsRawFd, FromRawFd};

    let directory = std::fs::File::open(root).context("open extracted image root")?;
    let name = std::ffi::CString::new(name)?;

    // The kernel ABI contains only integer fields, so zero initializes all reserved fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_CLOEXEC) as u64;
    // RESOLVE_IN_ROOT keeps absolute account symlinks inside the extracted image.
    // RESOLVE_NO_MAGICLINKS rejects proc-style links that could bypass that root.
    how.resolve = 0x10 | 0x02;
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };

    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(String::new());
        }

        return Err(error).context("open image account file beneath its root");
    }

    let file = unsafe { std::fs::File::from_raw_fd(descriptor as i32) };
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "image account file byte limit");

    String::from_utf8(bytes).context("image account file encoding")
}

/// Reports unavailable preparation on hosts which cannot confine account file lookups.
#[cfg(not(target_os = "linux"))]
fn read_accounts(_root: &Path, _name: &str) -> Result<String> {
    anyhow::bail!("image preparation requires Linux")
}

/// Keeps supported image stop signals explicit rather than silently replacing them with TERM.
fn stop_signal(signal: &str) -> Result<i32> {
    let name = signal.strip_prefix("SIG").unwrap_or(signal);
    let number = match name {
        "" | "TERM" => 15,
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "ABRT" | "IOT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "CHLD" | "CLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        "URG" => 23,
        "XCPU" => 24,
        "XFSZ" => 25,
        "VTALRM" => 26,
        "PROF" => 27,
        "WINCH" => 28,
        "IO" | "POLL" => 29,
        "PWR" => 30,
        "SYS" => 31,
        _ => name.parse().context("unsupported image stop signal")?,
    };
    ensure!((1..=64).contains(&number), "image stop signal range");

    Ok(number)
}

#[cfg(test)]
mod tests;
