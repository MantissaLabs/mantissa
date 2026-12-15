#[cfg(any(test, target_os = "linux"))]
use std::net::{IpAddr, ToSocketAddrs};

/// Resolve one configured socket address into its current IP address.
///
/// Mantissa accepts advertise addresses in `host:port` form. Several networking subsystems only
/// need the resolved IP portion so they can select local interfaces or publication identities
/// without duplicating the same socket-parsing logic.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn resolve_advertise_ip(addr: &str) -> Option<IpAddr> {
    addr.to_socket_addrs()
        .ok()?
        .next()
        .map(|socket| socket.ip())
}

/// Look up a link in the current network namespace. A missing link is expected
/// during provisioning, but any other lookup failure must stop configuration.
#[cfg(target_os = "linux")]
pub(crate) fn interface_index(name: &str) -> anyhow::Result<Option<u32>> {
    use anyhow::Context;

    let interface = std::ffi::CString::new(name).context("invalid interface name")?;

    // The string stays alive for the call and includes the required trailing NUL.
    let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
    if index != 0 {
        return Ok(Some(index));
    }

    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENODEV) {
        return Ok(None);
    }

    Err(error).with_context(|| format!("look up interface {name}"))
}
