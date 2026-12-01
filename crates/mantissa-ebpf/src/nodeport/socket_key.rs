/// Identifies the exact public socket the manager must hold before TC can intercept traffic.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NodePortSocketKey {
    address: [u8; 16],
    port: u16,
    protocol: u8,
    family: u8,
}

impl NodePortSocketKey {
    /// Encode the IPv4 address and wire-order port used by the publication selector.
    #[inline(always)]
    pub fn ipv4(address: [u8; 4], port: u16, protocol: u8) -> Self {
        let mut padded = [0; 16];
        padded[..4].copy_from_slice(&address);
        Self {
            address: padded,
            port,
            protocol,
            family: 4,
        }
    }

    /// Encode the IPv6 address and wire-order port for a v6-only socket.
    #[inline(always)]
    pub fn ipv6(address: [u8; 16], port: u16, protocol: u8) -> Self {
        Self {
            address,
            port,
            protocol,
            family: 6,
        }
    }

    /// Include the socket's IP family in its source prefix lookup.
    #[inline(always)]
    pub(super) const fn family(&self) -> u8 {
        self.family
    }
}
