/// Guest wire and behavior contract supported by this host and supervisor.
/// Increment this identity for incompatible changes, independently of build provenance.
pub const PROTOCOL: &str = "1";

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::PROTOCOL;

    /// Records each supported wire contract so changing fields requires a new identity.
    #[test]
    fn wire_contract_matches_protocol_identity() {
        let schema = include_str!("../../mantissa-protocol/schema/guest.capnp");
        let expected = match PROTOCOL {
            "1" => "96daeb883cb2eba0562848cb67b262897dce102302b380c0d02577f2670f1f6e",
            _ => panic!("register the wire contract for the new guest protocol identity"),
        };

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
