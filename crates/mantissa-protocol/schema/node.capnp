@0xde292e0f854316dc;

using import "info.capnp".Info;

interface Node {
  info @0 () -> (info :Info);
  # Report this host's hardware, resource usage and local network diagnostics.
}

struct NodeId {
  bytes @0 :Data;
  # Stable 16-byte UUID used to identify a node even if its address changes.
}
