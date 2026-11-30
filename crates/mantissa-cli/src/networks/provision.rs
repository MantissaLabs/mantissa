use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mantissa::network::snat::{SnatInventory, migration::writer_digest, validate_reservation};
use mantissa::network::types::NetworkDriver;
use mantissa_client::config::ClientConfig;
use mantissa_client::networks::{self, SnatReservationChange, SnatReservationWitness};
use uuid::Uuid;

use crate::cli::NetworkProvisionCommand;
use crate::output;

/// Record provisioning changes before a deployment job renders the affected node's configuration.
pub async fn provision(cfg: &ClientConfig, command: NetworkProvisionCommand) -> Result<()> {
    match command {
        NetworkProvisionCommand::Init { inventory } => {
            SnatInventory::initialize(&inventory)?;
            output::emit_line(format!("Created SNAT inventory at {}", inventory.display()));
        }
        NetworkProvisionCommand::Migrate {
            inventory,
            network_id,
            cidrs,
            writers,
        } => {
            migrate(cfg, &inventory, network_id, &cidrs, &writers).await?;
        }
        NetworkProvisionCommand::Assign {
            inventory,
            request_id,
            network_id,
            node_id,
            cidr,
        } => {
            let network = mantissa_client::networks::inspect_by_id(cfg, network_id).await?;
            if matches!(
                network.spec.status,
                networks::NetworkStatus::Deleting | networks::NetworkStatus::Deleted
            ) {
                bail!("network {network_id} is being removed");
            }
            let assignment = SnatInventory::open(&inventory)?.assign(
                request_id,
                network_id,
                node_id,
                &cidr,
                &network.spec.subnet_cidr,
                &network.spec.snat_source_cidrs,
            )?;
            output::emit_line(format!(
                "Recorded assignment revision {} for {node_id}",
                assignment.revision
            ));
        }
        NetworkProvisionCommand::Retire {
            inventory,
            request_id,
            network_id,
            node_id,
            cidr,
            fence_evidence,
        } => {
            let assignment = SnatInventory::open(&inventory)?.retire(
                request_id,
                network_id,
                node_id,
                &cidr,
                &fence_evidence,
            )?;
            output::emit_line(format!(
                "Recorded retirement in assignment revision {} for {node_id}",
                assignment.revision
            ));
        }
        NetworkProvisionCommand::Render { inventory, node_id } => {
            output::emit_line(SnatInventory::open(&inventory)?.render(node_id)?);
        }
    }

    Ok(())
}

/// Preflight every writer before installing any exclusion. Hold the inventory
/// while coordinating the migration so another provisioning job cannot race it.
async fn migrate(
    cfg: &ClientConfig,
    inventory: &Path,
    network_id: Uuid,
    cidrs: &[String],
    members: &[String],
) -> Result<()> {
    let _inventory = SnatInventory::open(inventory)?;
    let observed = networks::inspect_by_id(cfg, network_id).await?;
    let local_id = observed
        .reporting_node_id
        .context("coordinator did not report its node ID")?;
    let mut writers = BTreeMap::from([(local_id, cfg.clone())]);

    for member in members {
        let (id, socket) = member
            .split_once('=')
            .context("expected --writer NODE_ID=SOCKET")?;
        let id = Uuid::parse_str(id).with_context(|| format!("invalid writer ID {id}"))?;
        if socket.is_empty() || writers.contains_key(&id) {
            bail!("writer {id} needs one distinct admin socket");
        }

        writers.insert(
            id,
            ClientConfig {
                socket: Some(PathBuf::from(socket)),
                ..cfg.clone()
            },
        );
    }

    let mut cidrs = validate_reservation(&observed.spec.subnet_cidr, NetworkDriver::Vxlan, cidrs)?;
    cidrs.extend(observed.spec.snat_source_cidrs.iter().cloned());
    cidrs.sort_unstable();
    cidrs.dedup();

    let change = SnatReservationChange {
        network_id,
        subnet_cidr: observed.spec.subnet_cidr,
        previous_cidrs: observed.spec.snat_source_cidrs,
        cidrs,
        writer_digest: writer_digest(writers.keys().copied().collect()),
    };

    if change.previous_cidrs == change.cidrs {
        // A retry can reach the coordinator after commit but before the other writers saw it.
        check_writer(cfg, local_id, &change, false).await?;
    } else {
        for (&id, writer) in &writers {
            check_writer(writer, id, &change, false).await?;
        }

        let mut witnesses = Vec::with_capacity(writers.len());
        for (&id, writer) in &writers {
            witnesses.push(check_writer(writer, id, &change, true).await?);
        }

        tokio::time::timeout(
            Duration::from_secs(30),
            networks::commit_snat_reservation(cfg, &change, &witnesses),
        )
        .await
        .context("timed out committing SNAT reservation. Retry the migration")??;
    }

    for (&id, writer) in &writers {
        wait_for_reservation(writer, id, &change).await?;
    }

    output::emit_line(format!(
        "Reserved {} on network {network_id}",
        change.cidrs.join(", ")
    ));
    Ok(())
}

/// Bound the time spent waiting for one node and confirm the socket leads to the expected writer.
async fn check_writer(
    cfg: &ClientConfig,
    id: Uuid,
    change: &SnatReservationChange,
    install: bool,
) -> Result<SnatReservationWitness> {
    let witness = tokio::time::timeout(
        Duration::from_secs(30),
        networks::check_snat_reservation(cfg, change, install),
    )
    .await
    .with_context(|| format!("timed out checking writer {id}"))?
    .with_context(|| format!("writer {id} rejected the reservation"))?;
    if witness.node_id != id {
        bail!("socket for writer {id} belongs to {}", witness.node_id);
    }

    Ok(witness)
}

/// Wait for the committed spec to reach one writer before provisioning reports success.
async fn wait_for_reservation(
    cfg: &ClientConfig,
    id: Uuid,
    change: &SnatReservationChange,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let current = networks::inspect_by_id(cfg, change.network_id).await?;
            if current.reporting_node_id != Some(id) {
                bail!("socket for writer {id} changed during reservation migration");
            }
            if current.spec.subnet_cidr == change.subnet_cidr
                && current.spec.snat_source_cidrs == change.cidrs
            {
                return Ok(());
            }

            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .with_context(|| format!("writer {id} has not observed the reservation. Retry the migration"))?
}
