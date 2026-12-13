@0xc92570816b69a86f;

struct Info {
  cpu @0 :Cpu;
  # Processor model and core counts visible to the node.

  load @1 :Load;
  # Host load averages over one, five and fifteen minutes.

  os @2 :OperatingSystem;
  # Host operating system and kernel versions.

  hostname @3 :Text;
  # Host name for display. Use NodeId to identify the node across renames.

  memory @4 :Memory;
  # Physical memory and swap reported by the host.

  disk @5 :Filesystem;
  # Combined capacity and available space across the disks the node detected.

  gpu @6 :GpuInfo;
  # GPU inventory and capabilities (empty when no GPU is detected).

  nodeport @7 :NodePortInfo;
  # Local NodePort runtime state and dataplane counters.

  loadBalancer @8 :LoadBalancerInfo;
  # Local overlay VIP load-balancer state and dataplane counters.

  publicEndpoints @9 :List(PublicEndpointInfo);
  # Node-local public endpoint rows currently derived from service discovery.
}

struct Cpu {
  vendor @0 :Text;
  # CPU vendor identifier (e.g., "GenuineIntel").

  brand @1 :Text;
  # Marketing/brand string for the CPU model.

  codename @2 :Text;
  # Micro-architecture codename when available.

  frequency @3 :UInt64;
  # Nominal CPU frequency in MHz.

  numCores @4 :Int32;
  # Number of physical cores.

  logicalCpus @5 :Int32;
  # Number of logical CPUs visible to the OS.

  totalLogicalCpus @6 :Int32;
  # Total logical CPUs across all sockets.

  l1DataCache @7 :Int32;
  # L1 data cache size (as reported by the system, typically KB).

  l1InstructionCache @8 :Int32;
  # L1 instruction cache size (as reported by the system, typically KB).

  l2Cache @9 :Int32;
  # L2 cache size (as reported by the system, typically KB).

  l3Cache @10 :Int32;
  # L3 cache size (as reported by the system, typically KB).
}

struct OperatingSystem {
  name @0 :Text;
  # OS name (distribution or family).

  version @1 :Text;
  # OS version string.

  kernelVersion @2 :Text;
  # Kernel version string.
}

struct Memory {
  # Node.info reports memory and swap in bytes.

  total @0 :UInt64;
  # Total physical memory on the host.

  free @1 :UInt64;
  # Unused physical memory, excluding reclaimable pages.

  avail @2 :UInt64;
  # Memory available to applications, including pages the OS can reclaim.

  buffers @3 :UInt64;
  # The node leaves this at zero because it does not measure buffers separately.

  cached @4 :UInt64;
  # The node also leaves page cache usage at zero.

  swapTotal @5 :UInt64;
  # Total swap space configured on the host.

  swapFree @6 :UInt64;
  # Swap space still available to the host.
}

struct Load {
  one @0 :Float64;
  # 1-minute load average.

  five @1 :Float64;
  # 5-minute load average.

  fifteen @2 :Float64;
  # 15-minute load average.
}

struct Filesystem {
  total @0 :UInt64;
  # Sum of the reported disk capacities in bytes.

  free @1 :UInt64;
  # Sum of the available bytes across those disks.
}

struct GpuInfo {
  vendor @0 :Text;
  # GPU vendor identifier (e.g., "nvidia"). Empty when no GPU is detected.

  devices @1 :List(GpuDevice);
  # List of GPU devices detected on the host.
}

struct GpuDevice {
  index @0 :UInt32;
  # NVML device index (stable per boot).

  uuid @1 :Text;
  # Vendor-reported UUID (empty when unavailable).

  name @2 :Text;
  # Human-readable model name.

  memoryTotalBytes @3 :UInt64;
  # Total device memory in bytes.

  memoryFreeBytes @4 :UInt64;
  # Free device memory in bytes.

  computeCapability @5 :Text;
  # Compute capability (empty when unavailable).

  pciBusId @6 :Text;
  # PCI bus identifier (empty when unavailable).
}

struct NodePortInfo {
  desiredEnabled @0 :Bool;
  # Whether the operator intends NodePort to be enabled on this node.

  state @1 :Text;
  # Current NodePort runtime state label.

  resolvedIface @2 :Text;
  # External interface currently selected for NodePort attach.

  resolvedNodeIp @3 :Text;
  # External address currently advertised for NodePort traffic.

  activeNetworks @4 :UInt32;
  # Number of networks that currently publish at least one public service on this node.

  activePorts @5 :UInt32;
  # Number of distinct NodePort selectors currently programmed on this node.

  activeHostNetworks @6 :UInt32;
  # Number of host-access interfaces with NodePort ingress handling attached.

  vipCapacity @7 :UInt32;
  # Maximum number of VIP selectors the pinned NodePort map can hold.

  hostCapacity @8 :UInt32;
  # Maximum number of host-access network entries the pinned NodePort map can hold.

  flowCapacity @9 :UInt32;
  # Maximum number of active public flows across both address families.

  ingress @10 :PacketCounters;
  # Aggregated ingress counters for packets that matched one published NodePort selector.

  egress @11 :PacketCounters;
  # Aggregated return-path counters for packets that matched tracked NodePort NAT state.

  lastError @12 :Text;
  # Last runtime capability or programming error observed by the NodePort manager.

  statsError @13 :Text;
  # Last error encountered while reading NodePort dataplane counters.

  ingressDropReasons @14 :NodePortIngressDropReasons;
  # Breakdown of the ingress drop paths recorded by the NodePort tc program.

  flowDiagnostics @15 :NodePortFlowDiagnostics;
  # Flow occupancy and lifecycle counters for the shared NodePort conntrack caches.

  sourceMode @16 :Text;
  # Source-address contract currently enforced for published NodePort traffic.

  identitySource @17 :Text;
  # Why the current NodePort publication identity was selected.

  mapMemoryBytes @18 :UInt64;
  # Startup memory budget for public flows, sockets, source rules and private endpoint maps.

  flowSlotBytes @19 :UInt64;
  # Bytes budgeted for one active flow slot and its share of retained ports.

  sourcePrefixCapacity @20 :UInt32;
  # Number of source prefixes the publisher can hold across installed and staged rules.
}

struct PacketCounters {
  packets @0 :UInt64;
  # Number of packets that matched the dataplane path.

  bytes @1 :UInt64;
  # Number of bytes for matched packets.

  drops @2 :UInt64;
  # Number of packets dropped by the dataplane path.
}

struct NodePortIngressDropReasons {
  invalidIpv4Headers @0 :UInt64;
  # Packets dropped because the IPv4 header could not be parsed safely.

  invalidL4Headers @1 :UInt64;
  # Packets dropped because the TCP/UDP header was truncated or invalid.

  missingHostEntries @2 :UInt64;
  # Packets dropped because the host-access metadata for the target network was missing.

  natInsertFailures @3 :UInt64;
  # Packets dropped because the NodePort NAT flow maps rejected state insertion.

  rewriteFailures @4 :UInt64;
  # Packets dropped because header rewrite or checksum updates failed.

  fragmentedIpv4Packets @5 :UInt64;
  # Published IPv4 packets dropped because the tc dataplane does not admit fragmented ingress.
}

struct NodePortFlowDiagnostics {
  ipv4FlowPairs @0 :UInt32;
  # Number of active public IPv4 flows. Retired tuples do not count toward this value.

  ipv6FlowPairs @1 :UInt32;
  # Number of active public IPv6 flows. Retired tuples do not count toward this value.

  flowCreates @2 :UInt64;
  # Flows that acquired both a client lookup and a translated tuple.

  flowRetires @3 :UInt64;
  # Flows that stopped forwarding while their translated tuple remained reserved.

  flowMapInsertFailures @4 :UInt64;
  # New flow attempts that could not insert a flow record or port page.

  reverseMisses @5 :UInt64;
  # Candidate NodePort return packets that reached the return path without a live flow for the translated tuple.

  invalidConntrackTransitions @6 :UInt64;
  # Packets rejected because their TCP flags do not match the current flow state.

  returnPathBypassPackets @7 :UInt64;
  # Packets seen by the NodePort return hook that did not match any published return candidate and were ignored.

  sourcePolicyDrops @8 :UInt64;
  # Requests and replies dropped by the NodePort source rules since the current attach.

  capacity @9 :NodePortCapacityDiagnostics;
  # Events from the publisher's translated port allocator.

  retiredFlows @10 :UInt64;
  # Flows that stopped forwarding but still hold their translated tuple.
}

struct NodePortCapacityDiagnostics {
  portRangeFull @0 :UInt64;
  # Searches that found every port page full across the installed addresses for one backend.

  portSearchContention @1 :UInt64;
  # Searches that could not reserve a port while pages were being removed.

  portSearchBudgetExhausted @2 :UInt64;
  # Searches that stopped at the page limit with some pages still unchecked.
}

struct LoadBalancerInfo {
  desiredEnabled @0 :Bool;
  # Whether the operator intends the overlay BPF dataplane to be enabled on this node.

  programmedNetworks @1 :UInt32;
  # Number of local network map directories that currently pin an overlay load-balancer family.

  ipv4Vips @2 :UInt32;
  # Number of IPv4 VIPs currently programmed into the local overlay dataplane.

  ipv6Vips @3 :UInt32;
  # Number of IPv6 VIPs currently programmed into the local overlay dataplane.

  flowCapacity @4 :UInt32;
  # Maximum number of tracked overlay VIP NAT flows in each pinned LRU map.

  flowDiagnostics @5 :LoadBalancerFlowDiagnostics;
  # Live flow occupancy for the overlay VIP conntrack caches.

  statsError @6 :Text;
  # Last error encountered while reading overlay VIP dataplane counters.

  mapMemoryBytes @7 :UInt64;
  # Startup memory budget for overlay flow maps, VIP indexes and backend tables.

  backendMemoryBytes @8 :UInt64;
  # Portion of the overlay budget reserved for live and staged backend arrays.

  networkCapacity @9 :UInt32;
  # Number of overlays the budget can support at the chosen per-network sizes.

  vipCapacity @10 :UInt32;
  # Number of VIPs each overlay can keep in its index.
}

struct LoadBalancerFlowDiagnostics {
  ipv4FlowPairs @0 :UInt32;
  # Number of live IPv4 forward flow entries currently cached in the overlay VIP dataplane.

  ipv6FlowPairs @1 :UInt32;
  # Number of live IPv6 forward flow entries currently cached in the overlay VIP dataplane.
}

struct PublicEndpointInfo {
  serviceId @0 :Text;
  # Service UUID that owns the published endpoint.

  templateName @1 :Text;
  # Service template that declares the public endpoint.

  networkId @2 :Text;
  # Overlay network UUID whose local dataplane publishes the endpoint.

  nodeId @3 :Text;
  # Node UUID that owns this local endpoint row.

  nodeIp @4 :Text;
  # External node IP that a load balancer should target when ready.

  publicPort @5 :UInt16;
  # Host-facing NodePort exposed on nodeIp.

  protocol @6 :Text;
  # Transport protocol exposed by this endpoint, such as tcp or udp.

  ingressMode @7 :Text;
  # Public ingress policy that selected this endpoint.

  ingressPool @8 :Text;
  # Ingress pool name when ingressMode is ingress_pool.

  ready @9 :Bool;
  # Whether this node currently has the VIP and NodePort path programmed.

  generation @10 :UInt64;
  # Service generation used to derive this endpoint row.

  detail @11 :Text;
  # Empty when ready, otherwise the local reason this endpoint is not ready.

  appliedSourceCidrs @12 :List(Text);
  # Installed ranges for this address family. An empty list means host-local access.

  appliedManifestId @13 :Text;
  # UUID of the manifest that supplied the installed ranges. Both fields are absent
  # when the publisher has no confirmed rule for this socket.
}
