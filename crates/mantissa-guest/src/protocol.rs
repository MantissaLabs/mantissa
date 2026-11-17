/// Names the application drive in both guest configuration and Firecracker's HTTP API.
/// Its characters must satisfy the API's resource identifier rules.
pub const APPLICATION_DRIVE_ID: &str = "mantissa_application";

/// Identifies the guest wire fields and fixed application drive accepted by this host
/// and supervisor. A changed contract requires rebuilt artifacts.
pub const PROTOCOL: &str = "a5a867e78f483dffe57cbc1d7a5fad996e3c1ee53862f6814cf6f0ec32645578";

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{APPLICATION_DRIVE_ID, PROTOCOL};

    /// Records wire fields and the application drive name so incompatible artifacts
    /// cannot pass the guest handshake.
    #[test]
    fn wire_contract_matches_protocol_identity() {
        let schema = include_str!("../../mantissa-protocol/schema/guest.capnp");
        let expected = PROTOCOL;

        assert_eq!(fingerprint(schema, APPLICATION_DRIVE_ID), expected);
        let extended_timeout =
            schema.replace("timeoutMillis @2 :UInt32", "timeoutMillis @2 :UInt64");
        assert_ne!(extended_timeout, schema, "exec timeout declaration changed");
        assert_ne!(
            fingerprint(&extended_timeout, APPLICATION_DRIVE_ID),
            expected
        );
        assert_ne!(fingerprint(schema, "another_application"), expected);
    }

    /// Schema comments and layout do not change protocol compatibility.
    #[test]
    fn comments_do_not_change_protocol_identity() {
        let schema = include_str!("../../mantissa-protocol/schema/guest.capnp");

        assert_eq!(
            fingerprint(schema, APPLICATION_DRIVE_ID),
            fingerprint(
                &format!("# extra explanation\n{schema}\n"),
                APPLICATION_DRIVE_ID
            )
        );
    }

    /// Records wire fields and the fixed drive name while ignoring schema formatting.
    fn fingerprint(schema: &str, application_drive: &str) -> String {
        let fields = schema
            .lines()
            .flat_map(|line| line.split('#').next().into_iter().flat_map(str::chars))
            .filter(|character| !character.is_whitespace())
            .collect::<String>();

        format!(
            "{:x}",
            Sha256::digest(format!("{fields}{application_drive}").as_bytes())
        )
    }
}
