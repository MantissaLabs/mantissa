//! The NodePort publisher writes these map entries and the classifiers read them directly.
//! Ports and IP addresses are stored in network byte order.

use core::mem::{align_of, offset_of, size_of};

/// Both address families use the public port and transport protocol to look up a publication.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NodePortKey {
    pub port: u16,
    pub proto: u8,
    pub _pad: u8,
}

/// The IPv4 publication identifies the node address, overlay and target port for this selector.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NodePortEntry {
    pub publication_id: u64,
    pub target_port: u16,
    pub padding: [u8; 2],
    pub overlay_ifindex: u32,
    pub node_ip: u32,
    pub tail_padding: [u8; 4],
}

/// The IPv6 publication stores the full 16-byte node address.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NodePortEntry6 {
    pub publication_id: u64,
    pub target_port: u16,
    pub padding: [u8; 2],
    pub overlay_ifindex: u32,
    pub node_ip: [u8; 16],
}

// Both targets compile these checks. Every byte copied into a map must belong to a field,
// including the padding that the publisher sets to zero.
const _: () = {
    assert!(size_of::<NodePortKey>() == 4);
    assert!(align_of::<NodePortKey>() == align_of::<u16>());
    assert!(offset_of!(NodePortKey, port) == 0);
    assert!(offset_of!(NodePortKey, proto) == 2);
    assert!(offset_of!(NodePortKey, _pad) == 3);

    assert!(size_of::<NodePortEntry>() == 24);
    assert!(align_of::<NodePortEntry>() == align_of::<u64>());
    assert!(offset_of!(NodePortEntry, publication_id) == 0);
    assert!(offset_of!(NodePortEntry, target_port) == 8);
    assert!(offset_of!(NodePortEntry, padding) == 10);
    assert!(offset_of!(NodePortEntry, overlay_ifindex) == 12);
    assert!(offset_of!(NodePortEntry, node_ip) == 16);
    assert!(offset_of!(NodePortEntry, tail_padding) == 20);

    assert!(size_of::<NodePortEntry6>() == 32);
    assert!(align_of::<NodePortEntry6>() == align_of::<u64>());
    assert!(offset_of!(NodePortEntry6, publication_id) == 0);
    assert!(offset_of!(NodePortEntry6, target_port) == 8);
    assert!(offset_of!(NodePortEntry6, padding) == 10);
    assert!(offset_of!(NodePortEntry6, overlay_ifindex) == 12);
    assert!(offset_of!(NodePortEntry6, node_ip) == 16);
};
