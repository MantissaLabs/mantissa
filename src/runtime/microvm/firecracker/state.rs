use std::collections::HashMap;

use anyhow::{Result, ensure};
use mantissa_protocol::firecracker_capnp as wire;
use uuid::Uuid;

pub(super) use wire::FirecrackerStage as Stage;

/// Backend recovery data contains identities and results, never plaintext launch settings.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct State {
    pub stage: Stage,
    pub name: String,
    pub labels: HashMap<String, String>,
    pub uid: u32,
    pub cid: u32,
    pub application_lease: Uuid,
    pub boot_index: String,
    pub boot_manifest: String,
    pub executable_digest: String,
    pub created: i64,
    pub guest_pid: u32,
    pub exit_code: Option<i32>,
    pub error: String,
    pub attempt: u64,
    pub guest_build: String,
    pub image_digest: String,
    pub host_boot_id: Uuid,
}

impl State {
    /// Saves a typed recovery payload in the shared local instance ownership record.
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut message = capnp::message::Builder::new_default();
        let mut target = message.init_root::<wire::firecracker_state::Builder<'_>>();
        target.set_stage(self.stage);
        target.set_name(&self.name);
        target.set_uid(self.uid);
        target.set_cid(self.cid);
        target.set_application_lease(self.application_lease.as_bytes());
        target.set_boot_index(&self.boot_index);
        target.set_boot_manifest(&self.boot_manifest);
        target.set_executable_digest(&self.executable_digest);
        target.set_created(self.created);
        target.set_guest_pid(self.guest_pid);
        target.set_has_exit_code(self.exit_code.is_some());
        target.set_exit_code(self.exit_code.unwrap_or_default());
        target.set_error(&self.error);
        target.set_attempt(self.attempt);
        target.set_guest_build(&self.guest_build);
        target.set_image_digest(&self.image_digest);
        target.set_host_boot_id(self.host_boot_id.as_bytes());

        let mut labels = self.labels.iter().collect::<Vec<_>>();
        labels.sort_unstable();
        let mut output = target.init_labels(labels.len() as u32);

        for (index, (key, value)) in labels.into_iter().enumerate() {
            let mut label = output.reborrow().get(index as u32);
            label.set_key(key);
            label.set_value(value);
        }

        capnp::serialize::write_message_to_words(&message)
    }

    /// Rejects malformed ownership before recovery can use its host user or disk lease.
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= 64 * 1024,
            "microVM recovery record is too large"
        );
        let message = capnp::serialize::read_message(
            &mut std::io::Cursor::new(bytes),
            capnp::message::ReaderOptions::new(),
        )?;
        let source = message.get_root::<wire::firecracker_state::Reader<'_>>()?;
        let labels = source
            .get_labels()?
            .iter()
            .map(|label| {
                Ok((
                    label.get_key()?.to_str()?.to_owned(),
                    label.get_value()?.to_str()?.to_owned(),
                ))
            })
            .collect::<capnp::Result<HashMap<_, _>>>()?;
        let application_lease = Uuid::from_slice(source.get_application_lease()?)?;
        ensure!(
            !application_lease.is_nil(),
            "microVM application lease is missing"
        );
        ensure!(
            source.get_uid() != 0 && source.get_cid() > 2,
            "invalid microVM host identity"
        );

        Ok(Self {
            stage: source.get_stage()?,
            name: source.get_name()?.to_str()?.to_owned(),
            labels,
            uid: source.get_uid(),
            cid: source.get_cid(),
            application_lease,
            boot_index: source.get_boot_index()?.to_str()?.to_owned(),
            boot_manifest: source.get_boot_manifest()?.to_str()?.to_owned(),
            executable_digest: source.get_executable_digest()?.to_str()?.to_owned(),
            created: source.get_created(),
            guest_pid: source.get_guest_pid(),
            exit_code: source.get_has_exit_code().then_some(source.get_exit_code()),
            error: source.get_error()?.to_str()?.to_owned(),
            attempt: source.get_attempt(),
            guest_build: source.get_guest_build()?.to_str()?.to_owned(),
            image_digest: source.get_image_digest()?.to_str()?.to_owned(),
            host_boot_id: Uuid::from_slice(source.get_host_boot_id()?)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retains ownership and a real application result without any plaintext configuration.
    #[test]
    fn firecracker_state_round_trips_durable_identity_and_exit() {
        let state = State {
            stage: Stage::Stopped,
            name: "completed-workload".into(),
            labels: HashMap::from([("workload".into(), "example".into())]),
            uid: 3_000_000,
            cid: 3,
            application_lease: Uuid::new_v4(),
            boot_index: "accepted-boot-index".into(),
            boot_manifest: "selected-architecture-manifest".into(),
            executable_digest: "verified-firecracker-digest".into(),
            created: 1_700_000_000,
            guest_pid: 42,
            exit_code: Some(7),
            error: String::new(),
            attempt: 2,
            guest_build: "verified-supervisor-build".into(),
            image_digest: "accepted-application-digest".into(),
            host_boot_id: Uuid::new_v4(),
        };

        let restored = State::decode(&state.encode()).expect("restore Firecracker ownership");

        assert_eq!(restored, state);
    }

    /// Corrupt or oversized records cannot supply host identities to recovery.
    #[test]
    fn firecracker_state_rejects_malformed_records() {
        assert!(State::decode(b"incomplete ownership").is_err());
        assert!(State::decode(&vec![0; 64 * 1024 + 1]).is_err());
    }
}
