use ipnet::IpNet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SourceCidrError {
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

/// Parse and normalize the manifest ranges before building a socket's prefix map.
pub fn parse_source_cidrs(values: &[impl AsRef<str>]) -> Result<Vec<IpNet>, SourceCidrError> {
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
    use super::normalize_source_cidrs;

    /// A large rule can retain every nonadjacent range after normalization.
    #[test]
    fn source_cidrs_accept_more_than_64_distinct_prefixes() {
        let prefixes: Vec<_> = (0..96)
            .map(|host| format!("192.0.2.{}/32", host * 2))
            .collect();

        let normalized = normalize_source_cidrs(&prefixes).expect("normalize a large source rule");
        assert_eq!(normalized, prefixes, "keep all nonadjacent host ranges");
    }
}
