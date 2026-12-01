use core::mem::offset_of;

use aya_ebpf::{bindings::BPF_F_MARK_MANGLED_0, programs::TcContext};
use mantissa_ebpf::net::{TcpHeader, UdpHeader};

pub(crate) const UDP_PROTOCOL: u8 = 17;
pub(crate) const SOURCE_PORT_OFFSET: usize = offset_of!(UdpHeader, source);
pub(crate) const DESTINATION_PORT_OFFSET: usize = offset_of!(UdpHeader, dest);

/// Locate the checksum before changing a field in the TCP or UDP header.
#[inline(always)]
pub(crate) const fn transport_checksum_offset(protocol: u8) -> usize {
    if protocol == UDP_PROTOCOL {
        offset_of!(UdpHeader, check)
    } else {
        offset_of!(TcpHeader, check)
    }
}

/// Update the checksum after a NodePort address or port rewrite. Linux encodes a
/// computed UDP zero as all ones and leaves an omitted IPv4 checksum at zero.
#[inline(always)]
pub(crate) fn update_transport_checksum(
    ctx: &TcContext,
    transport_offset: usize,
    protocol: u8,
    old: u64,
    new: u64,
    flags: u64,
) -> Result<(), ()> {
    let flags = if protocol == UDP_PROTOCOL {
        flags | u64::from(BPF_F_MARK_MANGLED_0)
    } else {
        flags
    };

    ctx.l4_csum_replace(
        transport_offset + transport_checksum_offset(protocol),
        old,
        new,
        flags,
    )
    .map_err(|_| ())
}

/// Write a translated port and update the checksum before forwarding the packet.
#[inline(always)]
pub(crate) fn rewrite_transport_port(
    ctx: &mut TcContext,
    transport_offset: usize,
    port_offset: usize,
    protocol: u8,
    old: u16,
    new: u16,
) -> Result<(), ()> {
    if old == new {
        return Ok(());
    }

    ctx.store(transport_offset + port_offset, &new, 0)
        .map_err(|_| ())?;
    update_transport_checksum(
        ctx,
        transport_offset,
        protocol,
        u64::from(old),
        u64::from(new),
        2,
    )
}
