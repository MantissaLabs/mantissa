use std::collections::HashMap;

use anyhow::{Context, Result, ensure};
use mantissa_protocol::firecracker_capnp as wire;
use mantissa_volume::catalog::ReplicaKey;
use uuid::Uuid;

use crate::runtime::types::RuntimeNetworkConfig;

pub(super) use wire::FirecrackerStage as Stage;

/// Retains the admitted network plan and identifies the exact link opened by the VMM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Network {
    pub config: RuntimeNetworkConfig,
    pub link_index: u32,
}

/// Backend recovery data contains identities and results, never plaintext launch settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct State {
    pub stage: Stage,
    pub name: String,
    pub labels: HashMap<String, String>,
    pub uid: u32,
    pub cid: u32,
    pub application_lease: Uuid,
    pub boot_reference: String,
    pub boot_manifest: String,
    pub executable_digest: String,
    pub created: i64,
    pub guest_pid: u32,
    pub exit_code: Option<i32>,
    pub error: String,
    pub attempt: u64,
    pub disk_attempt: u64,
    pub awaiting_start: bool,
    pub startup_failed: bool,
    pub tty: bool,
    pub guest_build: String,
    pub image_digest: String,
    pub host_boot_id: Uuid,
    pub networks: Vec<Network>,
    pub egress: Option<crate::config::MicrovmEgressConfig>,
    pub volumes: Vec<ReplicaKey>,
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
        target.set_boot_reference(&self.boot_reference);
        target.set_boot_manifest(&self.boot_manifest);
        target.set_executable_digest(&self.executable_digest);
        target.set_created(self.created);
        target.set_guest_pid(self.guest_pid);
        target.set_has_exit_code(self.exit_code.is_some());
        target.set_exit_code(self.exit_code.unwrap_or_default());
        target.set_error(&self.error);
        target.set_attempt(self.disk_attempt);
        target.set_retry_count(self.attempt.saturating_sub(self.disk_attempt));
        target.set_awaiting_start(self.awaiting_start);
        target.set_startup_failed(self.startup_failed);
        target.set_tty(self.tty);
        target.set_guest_build(&self.guest_build);
        target.set_image_digest(&self.image_digest);
        target.set_host_boot_id(self.host_boot_id.as_bytes());

        let mut volumes = target.reborrow().init_volumes(self.volumes.len() as u32);
        for (index, key) in self.volumes.iter().enumerate() {
            let mut volume = volumes.reborrow().get(index as u32);
            volume.set_volume_id(key.volume_id().as_bytes());
            volume.set_generation(key.generation().get());
        }

        if let Some(egress) = &self.egress {
            let mut entry = target.reborrow().init_egress();
            entry.set_network_id(egress.network_id.as_bytes());
            entry.set_uplink(&egress.uplink);
            let mut destinations = entry.init_destinations(egress.destinations.len() as u32);

            for (index, destination) in egress.destinations.iter().enumerate() {
                destinations.set(index as u32, destination);
            }
        }

        let mut networks = target.reborrow().init_networks(self.networks.len() as u32);

        for (index, network) in self.networks.iter().enumerate() {
            let config = &network.config;
            let mut entry = networks.reborrow().get(index as u32);
            entry.set_network_id(config.network_id.as_bytes());
            entry.set_attachment_id(config.attachment_id.as_bytes());
            entry.set_address(config.address.to_string());
            entry.set_prefix(config.prefix);
            entry.set_mac(&config.mac);
            entry.set_mtu(config.mtu);
            entry.set_resolver(config.resolver.to_string());
            entry.set_link_index(network.link_index);
        }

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
        let volumes = source
            .get_volumes()?
            .iter()
            .map(|volume| {
                Ok(ReplicaKey::new(
                    mantissa_volume::VolumeId::new(Uuid::from_slice(volume.get_volume_id()?)?)?,
                    mantissa_volume::VolumeGeneration::new(volume.get_generation())?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let egress = if source.has_egress() {
            let egress = source.get_egress()?;
            let destinations = egress
                .get_destinations()?
                .iter()
                .map(|destination| Ok(destination?.to_str()?.to_owned()))
                .collect::<capnp::Result<_>>()?;

            Some(crate::config::MicrovmEgressConfig {
                network_id: Uuid::from_slice(egress.get_network_id()?)?,
                uplink: egress.get_uplink()?.to_str()?.to_owned(),
                destinations,
            })
        } else {
            None
        };
        let mut networks = Vec::new();

        for network in source.get_networks()?.iter() {
            let attachment_id = Uuid::from_slice(network.get_attachment_id()?)?;
            networks.push(Network {
                config: RuntimeNetworkConfig {
                    network_id: Uuid::from_slice(network.get_network_id()?)?,
                    attachment_id,
                    host_interface: crate::network::naming::host_iface_name(attachment_id),
                    address: network.get_address()?.to_str()?.parse()?,
                    prefix: network.get_prefix(),
                    mac: network.get_mac()?.to_str()?.to_owned(),
                    mtu: network.get_mtu(),
                    resolver: network.get_resolver()?.to_str()?.parse()?,
                },
                link_index: network.get_link_index(),
            });
        }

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
        let disk_attempt = source.get_attempt();
        let attempt = disk_attempt
            .checked_add(source.get_retry_count())
            .context("microVM launch attempts overflow")?;

        Ok(Self {
            stage: source.get_stage()?,
            name: source.get_name()?.to_str()?.to_owned(),
            labels,
            uid: source.get_uid(),
            cid: source.get_cid(),
            application_lease,
            boot_reference: source.get_boot_reference()?.to_str()?.to_owned(),
            boot_manifest: source.get_boot_manifest()?.to_str()?.to_owned(),
            executable_digest: source.get_executable_digest()?.to_str()?.to_owned(),
            created: source.get_created(),
            guest_pid: source.get_guest_pid(),
            exit_code: source.get_has_exit_code().then_some(source.get_exit_code()),
            error: source.get_error()?.to_str()?.to_owned(),
            attempt,
            disk_attempt,
            awaiting_start: source.get_awaiting_start(),
            startup_failed: source.get_startup_failed(),
            tty: source.get_tty(),
            guest_build: source.get_guest_build()?.to_str()?.to_owned(),
            image_digest: source.get_image_digest()?.to_str()?.to_owned(),
            host_boot_id: Uuid::from_slice(source.get_host_boot_id()?)?,
            networks,
            egress,
            volumes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Preserves the guest's exit result and network ownership when the daemon reopens its store.
    #[test]
    fn firecracker_state_round_trips_durable_identity_and_exit() {
        let network_id = Uuid::new_v4();
        let attachment_id = Uuid::new_v4();
        let network = Network {
            config: RuntimeNetworkConfig {
                network_id,
                attachment_id,
                host_interface: crate::network::naming::host_iface_name(attachment_id),
                address: "192.0.2.2".parse().unwrap(),
                prefix: 24,
                mac: "02:00:00:00:00:02".into(),
                mtu: 1450,
                resolver: "192.0.2.1".parse().unwrap(),
            },
            link_index: 12,
        };
        let egress = crate::config::MicrovmEgressConfig {
            network_id,
            uplink: "external0".into(),
            destinations: vec!["198.51.100.0/24".into()],
        };
        let state = State {
            stage: Stage::Stopped,
            name: "completed-workload".into(),
            labels: HashMap::from([("workload".into(), "example".into())]),
            uid: 3_000_000,
            cid: 3,
            application_lease: Uuid::new_v4(),
            boot_reference: format!("registry.example/boot@sha256:{}", "12".repeat(32)),
            boot_manifest: "selected-architecture-manifest".into(),
            executable_digest: "verified-firecracker-digest".into(),
            created: 1_700_000_000,
            guest_pid: 42,
            exit_code: Some(7),
            error: String::new(),
            attempt: 2,
            disk_attempt: 1,
            tty: true,
            awaiting_start: false,
            startup_failed: true,
            guest_build: "verified-supervisor-build".into(),
            image_digest: "accepted-application-digest".into(),
            host_boot_id: Uuid::new_v4(),
            networks: vec![network],
            egress: Some(egress),
            volumes: Vec::new(),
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
