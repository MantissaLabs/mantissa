use std::collections::HashMap;

use anyhow::{Context, Result};
use futures::TryStreamExt;
use rtnetlink::LinkUnspec;
use rtnetlink::packet_route::link::LinkAttribute;

use crate::model::Configuration;

/// Confirms assigned MACs exist before filesystem or immutable guest state changes.
pub(super) async fn preflight(configuration: &Configuration) -> Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
    let (_, indices) = links(&handle).await?;

    for network in &configuration.networks {
        ensure_index(&indices, &network.mac)?;
    }

    Ok(())
}

/// Uses one link snapshot for addresses and routes so retries do not repeatedly scan
/// guest interfaces.
pub(super) async fn configure(configuration: &Configuration) -> Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
    let (loopback, indices) = links(&handle).await?;

    if let Some(index) = loopback {
        handle
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await?;
    }

    for network in &configuration.networks {
        let index = ensure_index(&indices, &network.mac)?;

        handle
            .link()
            .set(
                LinkUnspec::new_with_index(index)
                    .mtu(network.mtu)
                    .up()
                    .build(),
            )
            .execute()
            .await?;

        let mut address = handle
            .address()
            .add(index, network.address, network.prefix)
            .replace();
        if network.address.is_ipv6() {
            // Mantissa owns address allocation. Skipping duplicate detection makes
            // the assigned IPv6 address usable before configure reports readiness.
            address.message_mut().header.flags |=
                rtnetlink::packet_route::address::AddressHeaderFlags::Nodad;
        }
        address.execute().await?;
    }

    configure_routes(&handle, configuration, &indices).await
}

/// Replaces routes by their exact interface and destination so a repeated configure
/// cannot duplicate them.
async fn configure_routes(
    handle: &rtnetlink::Handle,
    configuration: &Configuration,
    indices: &HashMap<[u8; 6], u32>,
) -> Result<()> {
    use rtnetlink::RouteMessageBuilder;
    use std::net::{Ipv4Addr, Ipv6Addr};

    for route in &configuration.routes {
        let index = ensure_index(indices, &route.mac)?;
        let message = match route.destination {
            std::net::IpAddr::V4(destination) => {
                let mut message = RouteMessageBuilder::<Ipv4Addr>::new()
                    .output_interface(index)
                    .destination_prefix(destination, route.prefix);
                if let Some(std::net::IpAddr::V4(gateway)) = route.gateway {
                    message = message.gateway(gateway);
                }

                message.build()
            }
            std::net::IpAddr::V6(destination) => {
                let mut message = RouteMessageBuilder::<Ipv6Addr>::new()
                    .output_interface(index)
                    .destination_prefix(destination, route.prefix);
                if let Some(std::net::IpAddr::V6(gateway)) = route.gateway {
                    message = message.gateway(gateway);
                }

                message.build()
            }
        };

        handle.route().add(message).replace().execute().await?;
    }

    Ok(())
}

/// Collects stable MAC identities and loopback from a single netlink response stream.
async fn links(handle: &rtnetlink::Handle) -> Result<(Option<u32>, HashMap<[u8; 6], u32>)> {
    let mut links = handle.link().get().execute();
    let mut indices = HashMap::new();
    let mut loopback = None;

    while let Some(link) = links.try_next().await? {
        for attribute in link.attributes {
            match attribute {
                LinkAttribute::Address(bytes) => {
                    if let Ok(mac) = <[u8; 6]>::try_from(bytes.as_slice()) {
                        indices.insert(mac, link.header.index);
                    }
                }
                LinkAttribute::IfName(name) if name == "lo" => {
                    loopback = Some(link.header.index);
                }
                _ => {}
            }
        }
    }

    Ok((loopback, indices))
}

/// Rejects a missing assigned interface instead of silently configuring another guest
/// link.
fn ensure_index(indices: &HashMap<[u8; 6], u32>, mac: &[u8; 6]) -> Result<u32> {
    indices
        .get(mac)
        .copied()
        .context("guest network MAC was not found")
}
