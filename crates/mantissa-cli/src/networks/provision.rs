use anyhow::Result;
use mantissa::network::snat::SnatInventory;
use mantissa_client::config::ClientConfig;

use crate::cli::NetworkProvisionCommand;
use crate::output;

/// Record provisioning changes before a deployment job renders the affected node's configuration.
pub async fn provision(cfg: &ClientConfig, command: NetworkProvisionCommand) -> Result<()> {
    match command {
        NetworkProvisionCommand::Init { inventory } => {
            SnatInventory::initialize(&inventory)?;
            output::emit_line(format!("Created SNAT inventory at {}", inventory.display()));
        }
        NetworkProvisionCommand::Assign {
            inventory,
            request_id,
            network_id,
            node_id,
            cidr,
        } => {
            let network = mantissa_client::networks::inspect_by_id(cfg, network_id).await?;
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
