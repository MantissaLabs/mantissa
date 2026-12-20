# Mantissa Configuration (RON)

Mantissa can load a RON configuration file to replace most `MANTISSA_*` environment variables.
The CLI already accepts `--config`, and when it is not provided Mantissa searches for the first
existing file in this order:

1) `/etc/mantissa/config.ron`
2) `~/.config/mantissa/config.ron`
3) `~/.mantissa/config.ron`
4) `./mantissa.ron`

If no file is found, Mantissa falls back to built-in defaults. Environment variables still
override the config for backwards compatibility.

## CLI helpers

- `mantissa config show` prints the resolved configuration.
- `mantissa config validate` validates the resolved configuration and exits.
- `mantissa config path` prints the config file path in use (or `<default>`).
- `mantissa init --advertise <host:port>` overrides `network.advertise_addr` for that daemon start.

## Hot reload

When Mantissa loads a config file, it watches that file for changes and reloads on updates.
Some changes require a restart to fully apply (Mantissa logs a warning when those fields change).

## Workload runtimes

Mantissa discovers Docker and Firecracker independently at startup. A node
can run either, both or neither. You can omit the entire `runtimes` section.
The scheduler uses each node's advertised capabilities and honors the
workload's `execution_platform`. A `microvm` request always needs Firecracker.

To prevent new microVM placements on a node, add this override to its
`config.ron`.

```ron
(
    runtimes: (
        microvm: (enabled: false),
    ),
)
```

Use `runtimes.oci.enabled` to disable Docker in the same way. Restart the
daemon after changing runtime settings or installing a missing runtime.
Mantissa rechecks registered runtimes every five seconds and shares changes
with peers. Disabling a runtime still allows recovery of earlier workloads.

### Docker

Mantissa advertises `oci` while it can reach Docker Engine. It uses the local
socket by default. To use another endpoint, set `runtimes.oci.host` or
`DOCKER_HOST`.

### Firecracker

Mantissa starts a Firecracker process for each VM. There is no separate
service to start. A worker needs the following prerequisites.

- Linux, a daemon running as root, working KVM and writable cgroup v2
  controllers for CPU, memory and process counts.
- The supported `firecracker` and `jailer` binaries. Use
  [the installer](../scripts/install-firecracker.sh) to get the matching pair.
- `umoci` and `mke2fs` to prepare application disks.

[Lima setup](../examples/README.md#run-a-firecracker-service-in-lima) installs
the tools on VMs configured for nested virtualization. If the tools are
outside the daemon's `PATH`, specify their paths in `runtimes.microvm.firecracker`,
`runtimes.microvm.jailer`, `images.umoci` and `images.mke2fs`.

Once per cluster, [install a signed guest](registry.md#select-a-firecracker-guest).
The default release repository is `ghcr.io/mantissalabs/guest`. Official
builds include the public key for verifying these releases.
Check `mantissa guest status` before submitting work with
`execution_platform: "microvm"`. Workers fetch the approved guest on demand.

### Firecracker resource settings

Each Firecracker worker reserves CPU and memory once for preparing disks.
If existing workloads leave too little room for that reserve at startup,
the node skips new VM placements until the next restart.

The default `overhead` settings allow up to two vCPUs per VM. In addition to
the workload's request, the scheduler reserves 50 millicores, 64 MiB inside
the guest and 128 MiB on the host per VM.

| Setting under `runtimes.microvm` | Default |
| --- | --- |
| `preparation_cpu_millis`, `preparation_memory_bytes` | 500 millicores, 256 MiB shared across image preparations |
| `max_parallel_preparations`, `max_parallel_starts` | 2 image preparations, 4 VM starts |
| `startup_timeout_secs`, `stop_timeout_secs` | 90 seconds to prepare and launch, 10 seconds to stop |
| `storage_limit_bytes` | 20 GiB shared by cached images, writable disks and saved session disks |
| `state_root`, `cache_root` | `/var/lib/mantissa/microvm`, `/var/cache/mantissa/microvm` |
| `uid_start`, `max_instances` | 1024 jailer identities starting at UID 3000000 |
| `gpu_pci_addresses` | Omit for [automatic VFIO GPU discovery](gpu-setup.md#firecracker-gpu-passthrough). List specific addresses to restrict access or use `[]` to disable GPU scheduling. |
| `gpu_capabilities` | Optional [model, memory and CUDA compute capability by PCI address](gpu-setup.md#firecracker-gpu-passthrough). The worker trusts these values for eligible VFIO devices. |

If multiple daemons share a host, give each Firecracker worker separate
state and cache directories and a distinct UID range.

## OCI registry

Add `registry: Some(())` to the top-level config on each node that needs
local Docker access to the cluster registry. The HTTPS listener binds to
`127.0.0.1:6581`. Use `registry.mantissa.localhost:6581` on every node,
regardless of the machine's hostname. If the host cannot resolve names
under `.localhost`, use `localhost:6581` or `127.0.0.1:6581`.

On first start, Mantissa creates one certificate covering all three addresses
under `<state-dir>/registry/tls/`. Each node has its own certificate authority
(CA). Lima setup installs the local CA for Docker automatically.

On other Linux hosts running the system Docker Engine, install each node's
own CA under all three addresses on that node. This example uses the default
state directory for a root daemon.

```sh
for host in registry.mantissa.localhost localhost 127.0.0.1
do
    sudo install -D -m 0644 /var/lib/mantissa/registry/tls/ca.crt \
        "/etc/docker/certs.d/$host:6581/ca.crt"
done
```

OCI clients that accept a CA file can use `<state-dir>/registry/tls/ca.crt`
directly. See [registry credentials](cli.md#registry-credentials) for login.

If the generated certificate predates `registry.mantissa.localhost`, stop
Mantissa before replacing it.

- On Lima, rerun [VM setup](../examples/README.md#run-a-firecracker-service-in-lima)
  to back up the old certificate and update Docker trust. Start Mantissa again.
- On other hosts, move only `<state-dir>/registry/tls/` to a private backup
  location. Start Mantissa to generate a new certificate, then install the
  new CA as shown above.

For clients on other hosts, provide a certificate for the advertised address and its key.

```ron
(
    registry: Some((
        bind: "0.0.0.0:6581",
        advertised_url: Some("https://registry.example.org:6581"),
        certificate: Some("/etc/mantissa/registry.pem"),
        private_key: Some("/etc/mantissa/registry-key.pem"),
    )),
)
```

Mantissa uses the advertised URL for token challenges and upload locations.
Restart the daemon after changing the listener settings.

To require three durable copies for newly allocated repositories, set this policy on each member.

```ron
(
    registry_storage: (
        enabled: true,
        replicas: 3,
    ),
)
```

- `registry_storage.enabled` defaults to `true` independently of the OCI listener.
  Set it to `false` to exclude a node when Mantissa chooses where to store durable copies.
- `registry_storage.replicas` defaults to `2` and accepts values from 1 through 32.
  Changes apply to newly allocated repositories.
- `registry_storage.read_cache_bytes` limits temporary image download files on one daemon.
  It defaults to 4 GiB (4,294,967,296 bytes). Set it to `0` to disable caching on that daemon.
- Set the `registry.failure-domain` node label to identify machines that share a rack or
  zone. Mantissa prefers to choose image holders from different labeled domains when possible.

See [Registry storage and availability](registry.md) for what to expect during cluster
setup, node maintenance, and outages.

## Example

```ron
(
    storage: (
        local_volume_root: Some("/var/lib/mantissa/volumes"),
        local_volume_enforce_capacity: true,
        gc: (
            enabled: true,
            interval_ms: 60000,
            tombstone_min_retention_ms: 604800000,
            tombstone_batch_limit: 1024,
            mvreg_batch_limit: 0,
            mvreg_max_values: None,
            stale_peer_rejoin_after_ms: 604800000,
        ),
    ),
    security: (
        session_ticket_ttl_secs: 86400,
    ),
    network: (
        advertise_addr: Some("node-1.example.com:6578"),
        wireguard: (
            enabled: true,
            port: Some(51820),
            manage_firewall: true,
        ),
        bpf: (
            attach: true,
            artifact_dir: Some("/opt/mantissa/bpf"),
        ),
        nodeport: (
            enabled: true,
            iface: Some("eth0"),
            ip: Some("192.168.1.10"),
        ),
    ),
    health: (
        probe_fanout: 5,
        probe_interval_ms: 1000,
        probe_timeout_ms: 1000,
        suspect_after_ms: 2000,
        down_after_ms: 6000,
        indirect_fanout_min: 3,
        indirect_fanout_max: 32,
    ),
    runtimes: (
        oci: (
            host: Some("unix:///var/run/docker.sock"),
        ),
    ),
    gpu: (
        device_overrides: Some("uuid:GPU-abc=id:GPU-abc"),
    ),
    scheduler: (
        reserved_cpu_millis: 250,
        reserved_memory_bytes: 268435456,
        target_slot_cpu_millis: 100,
        target_slot_memory_bytes: 134217728,
        max_slots: 65536,
    ),
    replication: (
        gossip_channel_capacity: 128,
        gossip_fanout: 5,
        gossip_tick_ms: 1000,
        sync_tick_ms: 5000,
        sync_fanout: 8,
        global_metadata_sync_tick_ms: 5000,
        global_metadata_sync_fanout: 8,
        workload_repair_fanout: 1,
        remote_admission_parallelism: 16,
        remote_assignment_parallelism: 16,
        service_shard_target_threshold: 256,
        service_shard_target_size: 128,
        service_shard_task_target_size: 128,
        service_shard_parallelism: 16,
    ),
)
```

## Config keys (and legacy env vars)

- `storage.local_volume_root`
- `storage.local_volume_enforce_capacity`
- `storage.gc.enabled`
- `storage.gc.interval_ms`
- `storage.gc.tombstone_min_retention_ms`
- `storage.gc.tombstone_batch_limit`
- `storage.gc.mvreg_batch_limit`
- `storage.gc.mvreg_max_values`
- `storage.gc.stale_peer_rejoin_after_ms`
- `security.session_ticket_ttl_secs` (env: `MANTISSA_SESSION_TICKET_TTL_SECS`)
- `network.advertise_addr` (env: `MANTISSA_ADVERTISE_ADDR`)
- `network.default_ip_family` (env: `MANTISSA_DEFAULT_IP_FAMILY`)
- `network.wireguard.enabled` (legacy: `MANTISSA_WIREGUARD_DISABLE`)
- `network.wireguard.port` (legacy: `MANTISSA_WIREGUARD_PORT`)
- `network.wireguard.manage_firewall` (legacy: `MANTISSA_WIREGUARD_NO_FIREWALL`)
- `network.bpf.attach` (legacy: `MANTISSA_BPF_NO_ATTACH`, `MANTISSA_SKIP_BPF`)
- `network.bpf.artifact_dir` (legacy: `MANTISSA_BPF_DIR`)
- `network.bpf.overlay_flow_capacity` (env: `MANTISSA_BPF_OVERLAY_FLOW_CAPACITY`)
- `network.nodeport.enabled` (legacy: disabled when BPF attach is disabled)
- `network.nodeport.iface` (legacy: `MANTISSA_NODEPORT_IFACE`)
- `network.nodeport.ip` (legacy: `MANTISSA_NODEPORT_IP`)
- `network.nodeport.vip_capacity` (env: `MANTISSA_NODEPORT_VIP_CAPACITY`)
- `network.nodeport.host_capacity` (env: `MANTISSA_NODEPORT_HOST_CAPACITY`)
- `network.nodeport.flow_capacity` (env: `MANTISSA_NODEPORT_FLOW_CAPACITY`)
- `health.probe_fanout`
- `health.probe_interval_ms`
- `health.probe_timeout_ms`
- `health.suspect_after_ms`
- `health.down_after_ms`
- `health.indirect_fanout_min`
- `health.indirect_fanout_max`
- [`runtimes.oci.enabled`](#docker) defaults to `true`.
- `runtimes.oci.host` (env: `MANTISSA_RUNTIME_OCI_HOST`, falls back to `DOCKER_HOST` when unset)
- [`runtimes.microvm.enabled`](#firecracker) defaults to `true`.
- [`runtimes.microvm.overhead` and worker limits](#firecracker-resource-settings)
- `gpu.device_overrides` (legacy: `MANTISSA_GPU_DEVICE_OVERRIDES`)
- `scheduler.reserved_cpu_millis` (env: `MANTISSA_SCHEDULER_RESERVED_CPU_MILLIS`)
- `scheduler.reserved_memory_bytes` (env: `MANTISSA_SCHEDULER_RESERVED_MEMORY_BYTES`)
- `scheduler.target_slot_cpu_millis` (env: `MANTISSA_SCHEDULER_TARGET_SLOT_CPU_MILLIS`)
- `scheduler.target_slot_memory_bytes` (env: `MANTISSA_SCHEDULER_TARGET_SLOT_MEMORY_BYTES`)
- `scheduler.max_slots` (env: `MANTISSA_SCHEDULER_MAX_SLOTS`)
- `replication.gossip_channel_capacity` (legacy: `MANTISSA_GOSSIP_CHANNEL_CAPACITY`)
- `replication.gossip_fanout` (legacy: `MANTISSA_GOSSIP_FANOUT`)
- `replication.gossip_tick_ms` (legacy: `MANTISSA_GOSSIP_TICK_MS`)
- `replication.sync_tick_ms` (legacy: `MANTISSA_SYNC_TICK_MS`)
- `replication.sync_fanout` (legacy: `MANTISSA_SYNC_FANOUT`)
- `replication.global_metadata_sync_tick_ms` (legacy: `MANTISSA_GLOBAL_METADATA_SYNC_TICK_MS`)
- `replication.global_metadata_sync_fanout` (legacy: `MANTISSA_GLOBAL_METADATA_SYNC_FANOUT`)
- `replication.workload_repair_fanout` (legacy: `MANTISSA_WORKLOAD_REPAIR_FANOUT`)
- `replication.remote_admission_parallelism` (legacy: `MANTISSA_REMOTE_ADMISSION_PARALLELISM`)
- `replication.remote_assignment_parallelism` (legacy: `MANTISSA_REMOTE_ASSIGNMENT_PARALLELISM`)
- `replication.service_shard_target_threshold` (legacy: `MANTISSA_SERVICE_SHARD_TARGET_THRESHOLD`)
- `replication.service_shard_target_size` (legacy: `MANTISSA_SERVICE_SHARD_TARGET_SIZE`)
- `replication.service_shard_task_target_size` (legacy: `MANTISSA_SERVICE_SHARD_TASK_TARGET_SIZE`)
- `replication.service_shard_parallelism` (legacy: `MANTISSA_SERVICE_SHARD_PARALLELISM`)

## Scheduler slot sizing guidance

Mantissa sets aside `scheduler.reserved_cpu_millis` and
`scheduler.reserved_memory_bytes` for the system. It also reserves memory
for eBPF maps and, on [Firecracker workers](#firecracker-resource-settings),
CPU and memory for preparing disks. The remaining resources are available
to workloads. Mantissa uses the larger of these two initial slot counts.

- `ceil(allocatable_cpu_millis / scheduler.target_slot_cpu_millis)`
- `ceil(allocatable_memory_bytes / scheduler.target_slot_memory_bytes)`

The result is capped by `scheduler.max_slots`, and CPU and memory are then
distributed evenly across the chosen slots. This keeps large-memory nodes from
placing excess memory into one final oversized slot.

On restart, leased and reserved slots keep their IDs and capacity. Mantissa
distributes the remaining CPU and memory among free slots, so a change in
runtime availability can change their size.

The default target granularity is `100m` CPU and `128MiB` memory, with a
`65536` slot safety ceiling. Lower target values increase tiny-task packing
density but make local scheduler snapshots larger. `scheduler.max_slots` cannot
exceed the hard scheduler snapshot decode limit.

## Service deployment sharding guidance

These settings bound the owner fanout used when deploying a large service
generation. They do not change the placement model: target nodes still prepare
capacity locally, and workload rows are still the replicated source of truth.

- `replication.service_shard_target_threshold`
  Minimum unique target-node count before the owner uses shard coordinators
  instead of contacting every target directly.
- `replication.service_shard_target_size`
  Maximum target nodes assigned to one target-peer shard.
- `replication.service_shard_task_target_size`
  Maximum replica starts sent in one coordinator request. Keep this separate
  from target size because one target node can receive many replicas.
- `replication.service_shard_parallelism`
  Maximum shard coordinator requests the generation owner keeps in flight.
- `replication.remote_admission_parallelism`
  Maximum remote peers contacted in parallel while preparing capacity.
- `replication.remote_assignment_parallelism`
  Maximum remote peers contacted in parallel while delivering workload
  assignment work.

Lower shard sizes create more coordinator requests with smaller batches. Higher
values reduce RPC count but put more placement and row-publishing work on each
coordinator. The defaults prefer fewer moving parts until a deployment targets
hundreds of nodes.

## Storage GC Guidance

`storage.gc` controls logical cleanup of replicated Redb domain rows. Logical
cleanup deletes safe tombstones and can compact selected MVReg registers, but
it does not guarantee that the Redb file shrinks immediately.

- `enabled`
  Starts or disables the background GC runner.
- `interval_ms`
  Sets the delay between bounded maintenance passes.
- `tombstone_min_retention_ms`
  Keeps tombstones locally for at least this long, even after every active peer
  has observed the same domain root.
- `tombstone_batch_limit`
  Bounds tombstones processed per domain in one pass.
- `mvreg_max_values`
  Enables MVReg compaction when set. Leave it unset unless the domain ranking
  policies are acceptable for the deployment.
- `mvreg_batch_limit`
  Bounds register rows inspected per domain in one pass. It must be greater
  than zero when `mvreg_max_values` is set.
- `stale_peer_rejoin_after_ms`
  Defines the stale-peer horizon operators should use for old left-node data
  directories. Keep this less than or equal to tombstone retention. Nodes that
  remained active but offline already block tombstone GC until they converge.

## Security Guidance

- `security.session_ticket_ttl_secs`
  Sets the maximum lifetime for durable peer session tickets. These tickets are
  bearer credentials used to reopen cluster sessions after reconnects and
  restarts. The default is `86400` seconds. Lower values reduce the usefulness
  of leaked tickets; higher values make long offline windows less likely to need
  credential-based renewal.

## NodePort guidance

## Default IP family guidance

Use `network.default_ip_family` to steer auto-created overlay networks when a
manifest does not request an explicit family.

- `auto` keeps the existing IPv4-first behavior on dual-stack hosts, but
  switches to IPv6 on IPv6-only hosts.
- `ipv4` forces IPv4 defaults.
- `ipv6` forces IPv6 defaults.

When `network.advertise_addr` is set, Mantissa also uses that configured socket
to infer the default family before falling back to host probing. This applies
to both literal socket addresses and hostname-based advertise addresses such as
`node-1.example.com:6578`.

Use the NodePort settings to define the externally visible socket Mantissa
publishes for services with `public_port`.

- `network.nodeport.iface`
  Set this explicitly when you want to pin NodePort attach to one host
  interface. It should be the interface that receives external traffic for
  `node_ip:public_port`. Do not use `lo` outside of local privileged tests.
  When unset, Mantissa falls back to best-effort interface autodetection.
- `network.nodeport.ip`
  This is the public address Mantissa publishes for NodePort services. It can
  be IPv4 or IPv6. When set, it wins over every other source. The configured
  address must match the family of the published VIPs served on the node. On
  multihomed, NATed, or policy-routed hosts, set it explicitly.
- `network.nodeport.source_mode`
  Controls what source address published backends observe. The current
  supported mode is `snat_publisher`. Backends see a private overlay address
  that Mantissa assigns to the publisher automatically.
- `network.bpf.overlay_flow_capacity`
  Sets the number of internal VIP flows each overlay can keep. Omit it to
  size the flow maps from the node's eBPF memory budget. Larger maps per
  overlay leave room for fewer overlays on the same node.
- `network.nodeport.vip_capacity`
  Sets the maximum number of published selectors on this node. Omit it to
  size the index from the available memory.
- `network.nodeport.host_capacity`
  Sets the maximum number of overlays that can publish on this node. Omit it
  to size the endpoint index from the available memory.
- `network.nodeport.flow_capacity`
  Sets the maximum number of active public flows shared by IPv4, IPv6, TCP,
  and UDP. Omit it to size the maps automatically. When the client map fills
  up, NodePort drops new requests and keeps existing flows. Translated ports
  stay reserved through their reuse delay in a separate map.
- `network.nodeport.default_snat_prefix_bits`
  Sets how much of a new VXLAN subnet Mantissa reserves for private NodePort
  addresses. The default adds two bits to the overlay prefix, reserving the last
  quarter of the subnet. Overlays with fewer than 16 addresses have no default
  reservation. Override the default at creation with `--snat-source-cidr` or
  use `--no-snat-reservation` to leave the whole subnet available to the overlay.
- `network.advertise_addr`
  This is the peer address published to the cluster. When `network.nodeport.ip`
  is unset, Mantissa reuses the IP portion of `network.advertise_addr` for
  NodePort when the family matches the published VIP and the selected attach
  interface actually owns that address. If neither value is set, Mantissa
  falls back to the first up, non-loopback, non-WireGuard interface with a
  usable address in the preferred family.

At startup, Mantissa budgets one sixteenth of the smaller of host memory and
the daemon's effective cgroup limit for network eBPF maps. With NodePort
enabled, three quarters of that budget goes to public maps. Overlay flow maps,
VIP indexes, and backend arrays share the rest. The scheduler sets aside the
budget before handing out memory to workloads. On restart it adjusts free
slots and preserves memory already committed to leases and workloads.

The explicit entry limits above are checked against this budget before
startup completes. Changes take effect on restart. A restart that changes
overlay map sizes rebuilds their pins, so drain traffic if active internal
connections need to be preserved. `mantissa info` shows the budgets and entry
limits selected at startup.

Mantissa assigns a private source address when a node first publishes a public
port on the overlay. It adds another address when a backend runs low on
translated ports. Existing connections keep their address and port.
`mantissa networks inspect` shows the reservation, the addresses granted to
the reporting node, and the addresses currently installed on its private link.

When an overlay is created, Mantissa divides its reserved addresses among the
members in the creator's view, excluding peers already reported down. Each
member can use its own addresses during a partition. If it needs more, it
asks a reachable owner to transfer unused space. New members use the same
mechanism. A service owner can use the ordinary
manifest on any member, including one that joined through a different peer.

When membership admits a peer or merges two cluster views, publishers that
used the same overlay name independently agree on one allocation history.
A publisher leaving the other history pauses publication while its old
addresses are withdrawn and delayed replies drain. Network inspection reports
when this is waiting for a peer.

A member that leaves returns its remaining space to a survivor. Eviction also
attempts this handoff. An unreachable member may still be serving traffic or
may have transferred some addresses to another member. Its space stays reserved
until Mantissa has positive evidence of withdrawal. Recover a failed node with
its current database, or give its replacement a fresh identity.

To add address space to an existing overlay, run
`mantissa networks provision migrate` with `--network-id` and one `--cidr`
for each prefix to add. Each added prefix uses the overlay's original list
of owners. A member can return the addresses already reserved when it leaves.
Its share of a prefix added after it leaves can therefore remain unused.
For each other node,
provide `--writer NODE_ID=SOCKET`. An SSH-forwarded admin socket can reach a
remote writer. The local daemon participates automatically.

Keep the deployment's writer roster and the overlay definition stable until
the command finishes. Include every writer, including nodes outside the local
cluster view. The command checks for occupied task, resolver, and VIP addresses
on every writer, then checks again while saving the exclusion. A missing writer
or an occupied address blocks publication. If the command is interrupted after
a node saves the exclusion, retry the same prefixes. That node continues to
exclude them across restarts. The command finishes once all writers can see the
published reservation.

Recommended production pattern:

```ron
(
    network: (
        advertise_addr: Some("node-1.example.com:6578"),
        nodeport: (
            enabled: true,
            iface: Some("eth0"),
            ip: Some("203.0.113.10"),
            source_mode: snat_publisher,
        ),
    ),
)
```

If the address used for peer traffic and the address used for public service
traffic are the same, you can omit `network.nodeport.ip` and rely on
`network.advertise_addr` instead.

Changing the BPF and NodePort map capacities requires a restart. The resolved
NodePort source mode, identity source, and dataplane limits are reported in
`mantissa info`.

## NodePort contract and caveats

- NodePort requires `network.bpf.attach = true` and a kernel with the
  `bpf_loop` helper, introduced in Linux 5.17.
- Public traffic supports both IPv4 and IPv6 publication in this release.
- Each published VIP must have a usable NodePort identity in the same address
  family. For IPv6 publication, use a global or ULA address; link-local IPv6
  addresses and `::1` are not valid public identities.
- Mantissa resolves `node_ip` from `network.nodeport.ip`, then
  `network.advertise_addr`, then an address already assigned to
  `network.nodeport.iface`, and finally by best-effort autodetect.
  Production nodes should still set `network.nodeport.iface` explicitly and
  usually set `network.nodeport.ip` on multihomed, NATed, or policy-routed
  hosts.
- `public_protocol` supports `tcp`, `udp`, and `tcp_udp`. If omitted, the
  default is `tcp`.
- Set `tasks[].public_source_cidrs` in the service manifest to allow external
  clients on the published socket. Each publishing node uses the same ranges
  and checks the client's original address. Omit the field or set it to `[]`
  to allow only connections from the publishing host. Update the service
  manifest to change the ranges while the node is running.
- Fragmented IPv4 is not supported by the current datapath. Mantissa drops
  published first fragments it can positively identify and reports those drops
  in `mantissa info`; later fragments cannot be matched safely without
  reassembly, so production traffic should still avoid fragmentation.
- Mantissa does not currently translate ICMP errors for the VIP or NodePort NAT
  paths. For TCP publication, Mantissa clamps SYN MSS to the effective
  host-access or overlay MTU before forwarding traffic into the dataplane.
  UDP and other non-TCP traffic still rely on correct MTU / PMTU behavior and
  should avoid fragmentation.
- NodePort assigns a port from 1,024 through 65,535 on a private overlay
  address. It tries the client's source port first when it falls in that range.
  If that port is in use, eBPF starts at a randomly chosen page and skips full
  pages until it finds a free port for that backend.
- A TCP handshake expires after four idle minutes. Once the client acknowledges
  the backend's SYN-ACK, the TCP idle timeout becomes two hours and four
  minutes. A UDP assignment expires after five idle minutes. After expiry or
  close, the tuple remains reserved for four minutes for TCP or two minutes
  for UDP.
- After a daemon restart, the publisher can immediately reuse an address with
  no outstanding translations in its previous kernel map. It reserves each
  busy address until its last translation and reuse interval have expired.
  In the meantime it can serve new connections from another assigned address.
- An orderly shutdown saves these waits in the node database. After a host
  reboot the publisher counts the new kernel's uptime toward the remaining
  wait. If an abrupt shutdown also loses the kernel map, the publisher keeps
  previously published addresses reserved for the full TCP idle and reuse
  intervals (two hours and eight minutes) from recovery. It can immediately
  use an address that it only prepared or one from a newly assigned block.
- `public_port + protocol` is cluster-global unique while a service still
  reserves that endpoint.
- Mantissa checks external requests at public ingress and checks replies at
  the private endpoint. It uses the kernel route to send an admitted reply to
  its next hop. These packets are redirected before Linux `INPUT` or `FORWARD`
  can see them. Use the service manifest to restrict clients by address and
  apply additional network-level restrictions upstream.
- External replies need kernel IP forwarding enabled on the host-access
  interface for the published address family. If forwarding is disabled,
  Mantissa keeps the port available to local clients and reports the external
  endpoint as unready with an empty applied source range list. Discovery
  reapplies the manifest ranges after forwarding is enabled. The reply hook
  counts a drop if Linux cannot route the restored packet or if it exceeds
  the route's MTU.
- A node can keep internal discovery healthy while its public NodePort path is
  degraded. Check `mantissa info` for the node-local NodePort runtime state and
  inspect the service lifecycle detail for `public endpoint: ...` errors.
