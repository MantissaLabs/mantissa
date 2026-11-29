use ipnet::IpNet;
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

/// Parse and normalize the manifest ranges before building a socket's prefix map.
pub fn parse_source_cidrs(values: &[impl AsRef<str>]) -> Result<Vec<IpNet>, SourceCidrError> {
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
    use super::{MAX_SOURCE_CIDRS, SourceCidrError, normalize_source_cidrs};

    /// Enforce the input bound even when all the prefixes could collapse into a single entry.
    #[test]
    fn source_cidr_limit_applies_before_aggregation() {
        let prefixes = ["0.0.0.0/0"; MAX_SOURCE_CIDRS + 1];

        let error =
            normalize_source_cidrs(&prefixes).expect_err("reject an oversized source grant");
        assert!(matches!(error, SourceCidrError::TooMany { count } if count == prefixes.len()));
    }
}
