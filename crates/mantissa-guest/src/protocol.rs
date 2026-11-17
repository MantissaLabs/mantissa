/// Identifies the exact guest wire fields accepted by this host and supervisor. A changed
/// contract requires rebuilt artifacts without retaining an older protocol path.
pub const PROTOCOL: &str = "9f16f701bf52e04cf0158a0c7e1f023fcfd044226a7c3af4630710893500324c";

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::PROTOCOL;

    /// Records the current wire contract so changed fields cannot reuse an older guest
    /// identity.
    #[test]
    fn wire_contract_matches_protocol_identity() {
        let schema = include_str!("../../mantissa-protocol/schema/guest.capnp");
        let expected = PROTOCOL;

        assert_eq!(fingerprint(schema), expected);
        assert_ne!(
            fingerprint(&schema.replace("timeoutMillis :UInt32", "timeoutMillis :UInt64")),
            expected
        );
    }

    /// Schema comments and layout do not change protocol compatibility.
    #[test]
    fn comments_do_not_change_protocol_identity() {
        let schema = include_str!("../../mantissa-protocol/schema/guest.capnp");

        assert_eq!(
            fingerprint(schema),
            fingerprint(&format!("# extra explanation\n{schema}\n"))
        );
    }

    /// Removes comments and whitespace before recording the current schema's wire fields.
    fn fingerprint(schema: &str) -> String {
        let fields = schema
            .lines()
            .flat_map(|line| line.split('#').next().into_iter().flat_map(str::chars))
            .filter(|character| !character.is_whitespace())
            .collect::<String>();

        format!("{:x}", Sha256::digest(fields.as_bytes()))
    }
}
