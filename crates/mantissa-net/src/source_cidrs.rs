use ipnet::IpNet;
use std::net::IpAddr;
use thiserror::Error;

/// Maximum number of prefixes one grant can submit before normalization.
pub const MAX_SOURCE_CIDRS: usize = 64;

#[derive(Debug, Error)]
pub enum SourceCidrError {
    #[error("expected at most {} prefixes, got {count}", MAX_SOURCE_CIDRS)]
    TooMany { count: usize },
    #[error(
        "prefix at index {index} must be a numeric IP address and prefix length, got {value:?}"
    )]
    Invalid { index: usize, value: String },
    #[error("prefix at index {index} has host bits set in {value:?}, use {network}")]
    HostBits {
        index: usize,
        value: String,
        network: IpNet,
    },
}

/// Validate a node or service grant and produce stable, disjoint ranges for storage and comparison.
pub fn normalize_source_cidrs(values: &[impl AsRef<str>]) -> Result<Vec<String>, SourceCidrError> {
    Ok(parse_source_cidrs(values)?
        .into_iter()
        .map(|prefix| prefix.to_string())
        .collect())
}

/// Find the addresses that both grants admit in the family of a public socket.
pub fn intersect_source_cidrs(
    node_grant: &[impl AsRef<str>],
    service_grant: &[impl AsRef<str>],
    publication_address: IpAddr,
) -> Result<Vec<IpNet>, SourceCidrError> {
    let same_family = |prefix: &IpNet| prefix.addr().is_ipv4() == publication_address.is_ipv4();
    let mut node = parse_source_cidrs(node_grant)?
        .into_iter()
        .filter(same_family)
        .peekable();
    let mut service = parse_source_cidrs(service_grant)?
        .into_iter()
        .filter(same_family)
        .peekable();

    let mut permitted = Vec::new();
    while let (Some(&node_prefix), Some(&service_prefix)) = (node.peek(), service.peek()) {
        // Overlapping CIDRs in the same family are nested. The narrower one is allowed by both.
        if node_prefix.contains(&service_prefix) {
            permitted.push(service_prefix);
        } else if service_prefix.contains(&node_prefix) {
            permitted.push(node_prefix);
        }

        // Discard the range that ends first. Later ranges in the other grant start beyond it.
        let node_end = node_prefix.broadcast();
        let service_end = service_prefix.broadcast();
        if node_end <= service_end {
            node.next();
        }
        if service_end <= node_end {
            service.next();
        }
    }

    Ok(permitted)
}

/// Validate each grant before sorting and merging it for comparison with another grant.
fn parse_source_cidrs(values: &[impl AsRef<str>]) -> Result<Vec<IpNet>, SourceCidrError> {
    if values.len() > MAX_SOURCE_CIDRS {
        return Err(SourceCidrError::TooMany {
            count: values.len(),
        });
    }

    let mut prefixes = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let value = value.as_ref();
        let prefix: IpNet = value.parse().map_err(|_| SourceCidrError::Invalid {
            index,
            value: value.to_owned(),
        })?;

        let network = prefix.trunc();
        if prefix != network {
            return Err(SourceCidrError::HostBits {
                index,
                value: value.to_owned(),
                network,
            });
        }
        prefixes.push(network);
    }

    let mut prefixes = IpNet::aggregate(&prefixes);
    prefixes.sort_unstable();
    Ok(prefixes)
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SOURCE_CIDRS, SourceCidrError, intersect_source_cidrs, normalize_source_cidrs,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Enforce the input bound even when all the prefixes could collapse into a single entry.
    #[test]
    fn source_cidr_limit_applies_before_aggregation() {
        let prefixes = ["0.0.0.0/0"; MAX_SOURCE_CIDRS + 1];

        let error =
            normalize_source_cidrs(&prefixes).expect_err("reject an oversized source grant");
        assert!(matches!(error, SourceCidrError::TooMany { count } if count == prefixes.len()));
    }

    /// Require both grants and ignore prefixes from the other address family.
    #[test]
    fn source_cidr_intersection_uses_both_grants_for_the_selected_family() {
        let node_grant = ["192.0.2.0/24", "2001:db8:20::/48", "203.0.113.8/32"];
        let service_grant = ["192.0.2.128/25", "198.51.100.0/24", "::/0"];
        let cases = [
            (Ipv4Addr::UNSPECIFIED.into(), "192.0.2.128/25"),
            (Ipv6Addr::UNSPECIFIED.into(), "2001:db8:20::/48"),
        ];

        for (address, expected) in cases {
            let allowed = intersect_source_cidrs(&node_grant, &service_grant, address)
                .expect("intersect the grants for one address family");

            assert_eq!(allowed, [expected.parse().unwrap()], "grant for {address}");
        }

        let empty_grant: [&str; 0] = [];
        let allowed =
            intersect_source_cidrs(&empty_grant, &service_grant, Ipv4Addr::UNSPECIFIED.into())
                .expect("an absent node grant is valid");
        assert!(
            allowed.is_empty(),
            "a service grant alone cannot admit a client"
        );
    }

    /// Keep every allowed range when the intersection is larger than either input list.
    #[test]
    fn source_cidr_intersection_can_exceed_the_input_limit() {
        let mut node_grant = vec!["192.0.2.0/24".to_string()];
        let mut service_grant = vec!["198.51.100.0/24".to_string()];
        for index in 0..MAX_SOURCE_CIDRS - 1 {
            let host = 2 * index;
            node_grant.push(format!("198.51.100.{host}/32"));
            service_grant.push(format!("192.0.2.{host}/32"));
        }

        let allowed =
            intersect_source_cidrs(&node_grant, &service_grant, Ipv4Addr::UNSPECIFIED.into())
                .expect("intersect two grants at the input limit");

        assert_eq!(allowed.len(), node_grant.len() + service_grant.len() - 2);
        assert_eq!(allowed[0], "192.0.2.0/32".parse().unwrap());
        assert_eq!(
            allowed[allowed.len() - 1],
            "198.51.100.124/32".parse().unwrap()
        );
    }
}
