//! Only the public classifiers use these maps. Keeping their definitions here
//! keeps the overlay objects from allocating a copy on every attachment.

pub(crate) mod checksum;
pub(crate) mod flow_events;
pub(crate) mod flow_keys;
pub(crate) mod flows;
pub(crate) mod ports;
pub(crate) mod publication;
pub(crate) mod publication_layout;
pub(crate) mod routing;
pub(crate) mod socket_key;
pub(crate) mod source_keys;
pub(crate) mod source_policy;
pub(crate) mod sources;
pub(crate) mod transport;
