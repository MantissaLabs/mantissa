use anyhow::{Context, Result};
use mantissa_protocol::network::{snat_reservation_change, snat_reservation_witness};
use uuid::Uuid;

use crate::{config::ClientConfig, connection};

/// A complete reservation and the network state and writer roster it was checked against.
pub struct SnatReservationChange {
    pub network_id: Uuid,
    pub subnet_cidr: String,
    pub previous_cidrs: Vec<String>,
    pub cidrs: Vec<String>,
    pub writer_digest: [u8; 32],
}

impl SnatReservationChange {
    /// Decode the same proposal on each writer and on the node that publishes it.
    pub fn from_reader(reader: snat_reservation_change::Reader<'_>) -> Result<Self> {
        Ok(Self {
            network_id: Uuid::from_slice(reader.get_network_id()?)?,
            subnet_cidr: reader.get_subnet_cidr()?.to_str()?.to_owned(),
            previous_cidrs: read_cidrs(reader.get_previous_cidrs()?)?,
            cidrs: read_cidrs(reader.get_cidrs()?)?,
            writer_digest: reader
                .get_writer_digest()?
                .try_into()
                .context("invalid reservation writer digest")?,
        })
    }

    /// Send the complete proposal so every witness signs the same change.
    pub fn write(&self, mut builder: snat_reservation_change::Builder<'_>) {
        builder.set_network_id(self.network_id.as_bytes());
        builder.set_subnet_cidr(&self.subnet_cidr);
        builder.set_writer_digest(&self.writer_digest);

        let mut previous = builder
            .reborrow()
            .init_previous_cidrs(self.previous_cidrs.len() as u32);
        for (index, cidr) in self.previous_cidrs.iter().enumerate() {
            previous.set(index as u32, cidr);
        }

        let mut proposed = builder.init_cidrs(self.cidrs.len() as u32);
        for (index, cidr) in self.cidrs.iter().enumerate() {
            proposed.set(index as u32, cidr);
        }
    }
}

/// A writer's identity and its signature after persisting the exclusion.
#[derive(Debug)]
pub struct SnatReservationWitness {
    pub node_id: Uuid,
    pub signature: Vec<u8>,
}

impl SnatReservationWitness {
    /// Read the witness returned to provisioning or included in a commit.
    pub fn from_reader(reader: snat_reservation_witness::Reader<'_>) -> Result<Self> {
        Ok(Self {
            node_id: Uuid::from_slice(reader.get_node_id()?)?,
            signature: reader.get_signature()?.to_vec(),
        })
    }

    /// Carry the witness from the writer to the daemon verifying the commit.
    pub fn write(&self, mut builder: snat_reservation_witness::Builder<'_>) {
        builder.set_node_id(self.node_id.as_bytes());
        builder.set_signature(&self.signature);
    }
}

/// Check one writer over its local admin socket and optionally install the exclusion.
pub async fn check_snat_reservation(
    cfg: &ClientConfig,
    change: &SnatReservationChange,
    install: bool,
) -> Result<SnatReservationWitness> {
    let session = connection::get_local_session(cfg).await?;
    let networks = session
        .get_networks_request()
        .send()
        .pipeline
        .get_networks();
    let mut request = networks.check_snat_reservation_request();
    let mut params = request.get();
    params.set_install(install);
    change.write(params.init_change());

    let response = request
        .send()
        .promise
        .await
        .context("check SNAT reservation")?;
    SnatReservationWitness::from_reader(response.get()?.get_witness()?)
}

/// Ask the coordinating daemon to verify every witness and publish the reservation.
pub async fn commit_snat_reservation(
    cfg: &ClientConfig,
    change: &SnatReservationChange,
    witnesses: &[SnatReservationWitness],
) -> Result<()> {
    let session = connection::get_local_session(cfg).await?;
    let networks = session
        .get_networks_request()
        .send()
        .pipeline
        .get_networks();
    let mut request = networks.commit_snat_reservation_request();
    let mut params = request.get();
    change.write(params.reborrow().init_change());
    let mut proofs = params.init_witnesses(witnesses.len() as u32);
    for (index, witness) in witnesses.iter().enumerate() {
        witness.write(proofs.reborrow().get(index as u32));
    }

    request
        .send()
        .promise
        .await
        .context("commit SNAT reservation")?;
    Ok(())
}

/// Read a reservation list while keeping validation in the daemon.
fn read_cidrs(reader: capnp::text_list::Reader<'_>) -> Result<Vec<String>> {
    reader
        .iter()
        .map(|cidr| Ok(cidr?.to_str()?.to_owned()))
        .collect()
}
