# Networking: VXLAN/Bridge Networks + eBPF Load Balancer + Host/Public Endpoints

This document explains how Mantissa wires container networks, how service
discovery (DNS) publishes service backends and VIPs, and how the eBPF datapath
implements a host-reachable “public endpoint” that load-balances across
replicas without breaking intra-overlay connectivity.

If you want to follow along in the code, the main entry points are:

- Network provisioning (bridge/vxlan/host-access veth): `src/network/controller.rs`
- Interface naming helpers: `src/network/attachment.rs`
- Container attachment provisioning: `src/network/attachment/linux.rs`
- Service discovery + VIP programming: `src/network/discovery.rs`
- Userspace LB map writer: `src/network/lb.rs`
- eBPF loader/attacher (TC/XDP) + pinning: `src/network/bpf/mod.rs`
- eBPF programs + shared structs: `crates/mantissa-ebpf/src/bin/*`, `crates/mantissa-ebpf/src/lib.rs`

## Quick mental model

Mantissa has two network drivers:

- `vxlan`: cluster-scoped overlay networking. Containers on different nodes can
  reach each other through VXLAN, optionally carried over WireGuard. VIPs and
  `public_port` NodePort exposure require this driver.
- `bridge`: node-local Linux bridge networking. Containers attached to the same
  bridge can reach each other only when they are on the same node. DNS returns
  only local-node backends, and templates that use `depends_on` across the same
  bridge network are co-located or rejected when placement makes that
  impossible.

Cluster-wide service reachability requires `vxlan`. Use `bridge` when local
pod-like composition is enough and cross-node networking should stay out of the
dataplane.

Services and jobs can also request static node-local host ports with `ports`.
This is separate from `public_port`: a host port binds only on the node that
runs the workload, while `public_port` is a VXLAN-only cluster NodePort
contract.

Manifest-backed services, jobs, and agents can declare the driver on the
top-level network entry:

```ron
networks: [
    (
        name: "local-app",
        driver: bridge,
    ),
]
```

1. Each network is a Linux bridge (`mnt-br-*`). VXLAN networks also attach a
   VXLAN port (`mvx-*`) to that bridge.
2. Each container gets a veth pair: host side (`mnth-*`) is plugged into the bridge; container side (`mntc-*`) lives in the container netns with an overlay IP and MAC.
3. Each network also gets a special host-access veth pair:
   - `mnhost-*` (host namespace, L3, owns the connected route for the overlay subnet)
   - `mnhp-*` (bridge peer, enslaved to the bridge)
4. Service discovery runs a per-network DNS server bound to the `mnhost-*` IP (not the bridge). DNS answers provide:
   - Rotated backend IP A records (so “normal” service discovery always works).
   - For VXLAN networks only, optionally a VIP A record (stable virtual IP)
     when the eBPF dataplane has been programmed.
5. Public endpoints are implemented on VXLAN networks by making the VIP
   reachable from the host namespace via `mnhost-*`, and then applying
   VIP→backend DNAT/SNAT in TC eBPF programs attached to `mnhp-*`.

## Glossary (minimal)

- **Bridge**: a virtual L2 switch inside Linux. It forwards Ethernet frames between ports.
- **Veth pair**: two virtual NICs back-to-back. A frame sent on one appears on the other.
- **VXLAN**: encapsulates L2 frames in UDP so a bridge can span multiple nodes.
- **FDB**: bridge forwarding database (“MAC → which port”). Mantissa programs static entries for VXLAN.
- **VIP**: “virtual IP” representing a service (stable address independent of replicas).
- **DNAT/SNAT**: rewrite destination/source IP (and related checksums) to steer traffic.
- **TC ingress/egress**: hooks in the Linux traffic control layer where eBPF classifiers can rewrite/drop packets.
- **bpffs**: special filesystem mounted at `/sys/fs/bpf` where eBPF maps can be pinned and shared.

## Per-network interfaces and naming

For a network with id `aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee`, Mantissa derives a “short id” from the first 8 hex digits (`aaaaaaaa`) and uses it in interface names:

| Interface | Example | What it is for |
| --- | --- | --- |
| Bridge | `mnt-br-aaaaaaaa` | L2 domain for the overlay network |
| VXLAN | `mvx-aaaaaaaa` | VXLAN tunnel device (UDP/4789) attached as a bridge port |
| Host access (host side) | `mnhost-aaaaaaaa` | Host namespace L3 interface; owns the overlay connected route |
| Host access (bridge peer) | `mnhp-aaaaaaaa` | Bridge port that injects host traffic into the bridge |
| Container veth (host side) | `mnth-<attach>` | Bridge port for a workload |
| Container veth (container side) | `mntc-<attach>` | Interface inside the container netns |

Conceptually (one node):

```
   host namespace
     |
     |  (connected route to overlay subnet, DNS binds here)
  mnhost-<net>
     |
   veth pair
     |
  mnhp-<net>  (bridge port; tc ingress/egress attaches here)
     |
  mnt-br-<net>  -- mvx-<net>  == VXLAN over UDP/4789 == remote nodes
     |
   mnth-<att> -- veth -- mntc-<att> (inside container netns)
```

## Control plane: how Mantissa wires the overlay

### Network provisioning (bridge + vxlan + host-access veth)

Implemented in `src/network/controller.rs` (Linux backend in the `platform` module).

On Linux (root required), Mantissa provisions and configures:

- A bridge `mnt-br-*`.
- For VXLAN networks, a VXLAN device `mvx-*` with learning disabled (Mantissa
  programs FDB entries instead).
- A per-network host-access veth pair `mnhost-*` ↔ `mnhp-*`:
  - `mnhp-*` is enslaved to the bridge so host-originated frames enter the bridge as “port ingress”.
  - Hairpin mode is enabled on relevant bridge ports so synthetic replies can egress back out the ingress port.
- The per-network “resolver IP” is assigned to `mnhost-*` (and removed from the bridge if it was there in older deployments).
  - This matters: it makes the overlay subnet a connected route via `mnhost-*`, so `ip route get <vip>` chooses `mnhost-*` and host traffic naturally traverses the same bridge path as containers.

### Remote forwarding (static VXLAN FDB entries)

Implemented via `src/network/attachment/linux.rs` (methods like `ensure_remote_fdb` / `ensure_flood_entry`).

Because VXLAN learning is disabled, Mantissa programs static “MAC → remote node IP” entries on `mvx-*`. This allows the bridge to forward unicast frames to remote containers (and remote host-access endpoints) without relying on flooding/learning.

Bridge networks do not create a VXLAN device and do not program remote FDB
entries. They are intentionally node-local.

### Container attachments (veth into the container netns)

Implemented in `src/network/attachment/linux.rs`:

- Create veth pair `mnth-*` ↔ `mntc-*`.
- Enslave `mnth-*` to the bridge `mnt-br-*`.
- Move `mntc-*` into the container’s network namespace.
- Assign IP/MAC in the container netns (allocation logic in `src/network/allocator.rs`).

## Service discovery (DNS) and VIP assignment

Implemented in `src/network/discovery.rs`.

### DNS name format

Queries use:

```
<template>.<service>.<network>.svc.mantissa
```

Example: `backend.discovery-demo.demo-network.svc.mantissa`, where the
labels are template `backend`, service `discovery-demo`, and network
`demo-network`.

The DNS server for a network binds to the resolver IP on `mnhost-*` (UDP/53).

### How answers are built

For a service name lookup, Mantissa:

1. Lists “ready” network attachments for the network.
2. Filters them to tasks that match the owning service and task-template labels. Bridge networks
   also filter out attachments from other nodes.
3. Optionally probes health (if configured) and refreshes backend MACs.
4. Returns:
   - one stable VIP record for VXLAN networks when the eBPF dataplane is programmed successfully,
   - otherwise a rotated list of backend attachment IPs as the fallback path.

Normal service discovery should prefer the stable VIP whenever Mantissa can
program it. Bridge networks always use backend-only DNS and only publish
local-node backends. The backend-only DNS path also exists so VXLAN discovery
still works during degraded startup or in environments where VIP programming is
unavailable.

### VIP computation (deterministic)

`compute_service_vip` derives:

- A VIP IPv4 address: stable hash over `(network_id, "<template>.<service>")`
  mapped into the overlay subnet.
  - VIPs use `0 mod 4` host offsets to avoid colliding with resolver IPs
    (`1 mod 2`) and task attachment IPs (`2 mod 4`).
  - If the candidate VIP collides with an existing backend IP, it walks forward.
- A deterministic locally administered VIP MAC (`02:...`), also derived from the hash.

### Node-local host ports

Service task templates and job executions can declare static host port
bindings:

```ron
ports: [
    (
        name: "http",
        target: 8080,
        host: 18080,
        host_ip: "0.0.0.0",
        protocol: tcp,
    ),
]
```

`target` is the container port. `host` is the static port reserved on the node
that runs the workload. `host_ip` defaults to `0.0.0.0`, and `protocol`
defaults to `tcp`.

The scheduler avoids placing two active workloads with conflicting host port
bindings on the same node. This is intentionally node-local: replicated
services that declare a host port can still spread across nodes, but two
replicas cannot land on the same node if they reserve the same local socket.
Static host ports also share the ownership namespace with `public_port`
NodePort endpoints, so Mantissa rejects or avoids placements that would make a
host-port binding overlap a cluster public endpoint.
During rolling updates, a replacement whose static host ports overlap the
previous replica's host ports is executed stop-first for that rollout chunk,
even when the service update strategy is otherwise `start_first`.
Dynamic host ports are not part of the current contract because Mantissa does
not yet expose an allocation-reporting field for operators or dependent
workloads.

### Public endpoints (NodePort contract)

Services declare a published socket per task template with `public_port` in the
RON manifest. External clients also need a matching entry in that template's
`public_source_cidrs`. The request and reply hooks check the original client
address against the ranges currently installed for the socket. The publishing
host can connect through loopback even when the list is empty.

For example, this task exposes port 8443 to the listed client networks.

```ron
public_port: Some(8443),
public_source_cidrs: ["192.0.2.0/24", "2001:db8:20::/48"],
```

Use your actual client ranges when deploying the manifest. Each socket uses the
ranges that match its address family. Manifest files and service deployment
requests can use up to 2 MiB. Mantissa combines duplicate, overlapping and
adjacent ranges before installing a rule.

On each publisher, installed rules and replacements share a prefix budget based
on the node's memory. Mantissa installs all prefixes for a replacement before
switching the socket to it. If the replacement fails, the socket stops allowing
external traffic and its endpoint reports the error. Host forwarding rules apply
wherever the packet path passes through the Linux forwarding hook.

Upgrade deployment clients and daemons before relying on the manifest ranges.
Older clients can omit the ranges when submitting a deployment, and older
publishers can expose ports without enforcing them. Enforce the intended ranges
upstream while upgrading or rolling back publishers.

Use `mantissa ingress endpoints` or `GET /v1/ingress/endpoints` to check what
each socket has installed. The REST response includes `applied_manifest_id`
and `applied_source_cidrs`. An empty list confirms host-local access and
`null` means the publisher has no confirmed rule. A publisher that still
reports an older manifest keeps its installed ranges in the response and is
excluded from ready-only results until it applies the selected deployment.

`public_port` is accepted only on VXLAN networks. Bridge networks are
node-local and do not have a cluster-wide VIP or NodePort datapath.

When a template declares `public_port`, Mantissa keeps two related datapaths in
sync:

- The overlay VIP used for internal discovery and backend load balancing.
- A NodePort listener on each capable node at `node_ip:public_port`.

The external listener port and the backend listen port are not forced to be the
same. Mantissa targets the readiness probe port first, then a TCP/HTTP liveness
probe port when one is declared, and only falls back to `public_port` when the
template does not expose a more specific service port signal.

`node_ip` is resolved in this order:

- `network.nodeport.ip`
- the IP component of `network.advertise_addr`
- the address already assigned to `network.nodeport.iface`
- best-effort interface autodetection

For production, set `network.nodeport.iface` explicitly and prefer an explicit
`network.nodeport.ip` on multihomed, NATed, or policy-routed hosts. If you
reuse `network.advertise_addr`, the selected attach interface must actually own
that address.

Publication family and source-IP contract:

- NodePort publication works for both IPv4 and IPv6.
- Each published VIP must be paired with a `node_ip` in the same family.
- If the selected interface does not have a usable address in that family, the
  NodePort runtime degrades instead of silently publishing the wrong address.
- IPv6 publication requires a global or ULA address. Link-local IPv6 addresses
  are rejected as public NodePort identities.
- `network.nodeport.source_mode` makes the source-address contract explicit.
  The current release supports `snat_publisher` only.
- In `snat_publisher` mode, backends see a private overlay address from the
  publisher's assignment. A publisher needs an assignment for each overlay
  on which it exposes services.

Protocol scope:

- `public_protocol` defaults to `tcp`
- `udp` and `tcp_udp` are also supported
- `tcp_udp` reserves both concrete protocol claims

Port ownership is cluster-global in this release. A given `public_port +
protocol` can only be owned by one service at a time, and overlapping claims
are rejected during deployment admission.

Important: Mantissa publishes `node_ip:public_port`, but it does not make that
socket Internet-routable by itself. Routing, firewall openings, and any
upstream load balancer configuration remain operator responsibilities.

## eBPF datapath (VIP load balancing)

eBPF programs live in `crates/mantissa-ebpf/src/bin/*.rs` and are loaded/attached by `src/network/bpf/mod.rs`.

### Programs and attach points

Compiled BPF objects live under `target/bpf/*.bpf.o` (built automatically on Linux by `build.rs`; set `MANTISSA_SKIP_BPF=1` to skip or `MANTISSA_BPF_DIR` to override the search path).

| Program | Attach point | Responsibility | Key maps |
| --- | --- | --- | --- |
| `vxlan_xdp` | XDP on `mvx-*` | Frame sanity checks for VXLAN ingress; drops non IPv4/IPv6/ARP or non-unicast sources. | `VXLAN_STATS` |
| `bridge_xdp` | XDP on `mnt-br-*` | L2 sanity checks for bridged traffic. | `BRIDGE_XDP_STATS` |
| `bridge_tc_ingress` | TC ingress on `mnhp-*` (fallback: `mnt-br-*`) | VIP ARP/NDP responder + DNAT (VIP→backend) + TCP SYN MSS clamping + flow-cache seeding for TCP/UDP. | `BRIDGE_TC_INGRESS_STATS`, `LB_VIPS`, `LB_BACKEND_SETS`, `LB_FWD`, `LB_REV`, `LB_RUNTIME_V4`, plus the `*_V6` map family for IPv6 overlays |
| `bridge_tc_egress` | TC egress on `mnhp-*` (fallback: `mnt-br-*`) | SNAT return path (backend→VIP) using cached reverse mapping. | `BRIDGE_TC_EGRESS_STATS`, `LB_REV`, `LB_REV_V6` |
| `nodeport_tc_ingress` | TC ingress on `network.nodeport.iface` and `lo` | Checks the public socket and source rule, picks a backend, then translates and sends the request to that backend. | `NODEPORT_TC_INGRESS_STATS`, `NODEPORT_TC_FLOW_EVENTS`, `NODEPORT_SOURCE_RULES`, `NODEPORT_BACKENDS`, `NODEPORT_VIPS`, `FLOW_CLIENTS`, `FLOW_PORTS`, `NODEPORT_PORT_PAGES`, `NODEPORT_PRESSURE`, `NODEPORT_SOURCES`, plus the `*_V6` map family for IPv6 publication |
| `nodeport_tc_egress` | TC egress on `mnsn-*` | Matches replies from the backend, checks the current rule for external clients, and restores the public socket and client addresses. | `NODEPORT_TC_EGRESS_STATS`, `NODEPORT_TC_FLOW_EVENTS`, `NODEPORT_SOURCE_RULES`, `FLOW_CLIENTS`, `FLOW_PORTS`, `NODEPORT_REPLY_PATHS` |

The “attach to `mnhp-*`” choice is what makes host-originated `curl http://<vip>:<port>` go through the eBPF load balancer reliably: it is the bridge port where host traffic enters/exits the overlay bridge.

### Map pinning and sharing

Overlay LB maps are pinned under:

```
/sys/fs/bpf/mantissa/<network-uuid>/
```

NodePort maps are pinned under:

```
/sys/fs/bpf/mantissa/nodeport/
```

Pinning is important because:

- Both TC programs (ingress and egress) must share the same NAT state maps (`LB_FWD`, `LB_REV`).
- Userspace must write VIPs/backends into the exact same map instances the kernel programs read.
- NodePort diagnostics read the pinned per-CPU stats maps from bpffs instead of
  relying on in-process loader state.

Mantissa pins each backend table index in its overlay directory. Discovery and
the bridge classifier open that same pin. Other LB maps can also be found
under `tc/globals` on some kernels. NodePort pins `NODEPORT_*` maps in a fixed
node-local directory.

### LB maps (layout)

The `lb` module defines the flow and VIP layouts. `backend_table_layout.rs`
defines the backend slots shared by discovery and the eBPF programs.

- `LB_VIPS` (`HashMap<VipKey, VipEntry>`)
  - Key: `VipKey { vip: u32 }`
  - Value: the virtual MAC used for neighbor replies and return traffic.
  - Max VIPs: `MAX_VIPS = 4096`
- `LB_BACKEND_SETS` (`HashOfMaps<VipKey, BackendTable>`)
  - Each VIP points to one array. Slot zero contains the backend count and a digest that identifies
    the table contents. Each remaining slot contains one backend IP and MAC.
  - Discovery fills a new array before replacing the VIP's reference. A packet reads the count and
    selected backend from the same array even when discovery publishes an update during lookup.
  - The publisher checks that the old and new arrays both fit in the node's
    backend table budget before it publishes a replacement.
- `LB_FWD` / `LB_REV` (`LruHashMap<Flow4, NatEntry>`)
  - `Flow4` is the normalized 5‑tuple.
  - `NatEntry` contains VIP and backend IP/MAC for rewrites.
- `LB_RUNTIME_V4` (`HashMap<u32, BridgeRuntimeConfig>`, 1 entry)
  - Key: `0`
  - Value: `BridgeRuntimeConfig { tcp_mss, ... }`
  - Userspace programs the effective IPv4 TCP MSS derived from the network MTU.
- Stats maps (`*_STATS`) are per-CPU counters (packets/bytes/drops) and can be inspected with `bpftool`.

### Flow keys: deterministic bytes matter

The `Flow4` key includes explicit padding bytes:

- Rust would otherwise leave implicit struct padding uninitialized.
- Uninitialized bytes inside the key would cause map lookups to miss (ingress and egress would compute “different” keys).

Both ingress/egress programs explicitly set the padding to zero when constructing keys.

### Ingress (VIP → backend DNAT)

`bridge_tc_ingress`:

1. Accepts only IPv4 TCP/UDP packets whose first fragment carries the complete
   transport header.
2. Builds a `Flow4` key from the pre-NAT 5‑tuple and looks in `LB_FWD`.
3. On cache miss, reads the VIP's current backend table and hashes the flow to choose a slot.
4. Applies DNAT:
   - `eth.dst = backend_mac`
   - `ip.dst = backend_ip`
   - Updates IPv4 and TCP/UDP checksums using kernel helpers (`l3_csum_replace`, `l4_csum_replace` with `BPF_F_PSEUDO_HDR`).
5. Clamps TCP SYN MSS to the per-network ceiling from `LB_RUNTIME_V4` before
   the packet reaches the backend.
6. Seeds `LB_FWD` and `LB_REV` so the return path can be reversed.

It also contains a VIP ARP responder that synthesizes ARP replies for configured VIPs by rewriting ARP requests in-place and using `clone_redirect` back to the ingress port.

### Load-balancing policy

The TC ingress program hashes the flow's five-tuple and uses the result to select one backend
from the VIP's current table. It saves the selected backend so subsequent packets and replies use
the same connection state. Separate connections can select the same backend in a row.

### Egress (backend → VIP SNAT)

`bridge_tc_egress`:

1. Parses IPv4 TCP/UDP packets whose first fragment carries the complete
   transport header.
2. Builds a reverse `Flow4` key (backend→client direction) and looks it up in `LB_REV`.
3. On hit, applies SNAT so the client sees the VIP identity:
   - `eth.src = vip_mac`
   - `ip.src = vip`
   - Updates checksums via helpers.

### Userspace programming (VIPs + backends)

`src/network/lb.rs` (`BpfLoadBalancer::sync_vip`) is called from service discovery refresh loops:

- Publishes the virtual MAC in `LB_VIPS` and replaces the VIP's reference in `LB_BACKEND_SETS`
  when healthy backends change. If no backends are healthy, it removes the reference.
- Keeps `LB_FWD` and `LB_REV` during unchanged refreshes. Changes to the published VIP or backend
  set still clear that VIP's cached flows.

## Failure semantics and diagnostics

Declaring `public_port` is a real contract, not best-effort wiring.

- If a service loses healthy backends, its public endpoint is degraded and the
  replicated service row records a `public endpoint: ...` lifecycle detail.
- If VIP programming fails, internal DNS/backend discovery can still continue,
  but the public endpoint is marked degraded instead of silently treated as
  healthy.
- If NodePort attach, host-access setup, or map programming fails on a node,
  the NodePort runtime moves to `degraded` and the service refresh records an
  explicit public-endpoint failure.
- Admission rejects conflicting `public_port + protocol` claims before a new
  deployment can race an existing owner.

The node-local runtime view is exposed through:

```bash
mantissa info
```

The `Network` / `NodePort` section shows whether the runtime is `disabled`,
`pending`, `ready`, or `degraded`, plus the resolved iface/IP, identity source,
active port counts, capacity limits, packet counters, and flow diagnostics such
as active flow pairs, candidate reverse misses, return-path bypass packets,
invalid conntrack transitions, failed flow-map inserts, and fragmented IPv4
ingress drops.
`source_policy_drops` counts requests and replies denied by the installed
source rules on this node since the flow maps were created.
`flow_map_insert_failures` counts opening packets that could not add a flow
record or port page. The maps preserve established flows when they run out
of space.

After trying the client port, NodePort searches up to 512 pages. It checks one
page on each installed source address before advancing to the next page. It
can check every page when there are up to eight addresses. For larger pools,
each opening packet starts at a randomly selected address and page.

- `port_range_full` counts searches that checked every page for the backend
  and found them all full.
- `port_search_contention` counts searches that found no free port while a
  page was being removed.
- `port_search_budget_exhausted` counts searches that stopped at the page
  limit with some pages still unchecked.

A worker checks flow ownership in short batches, even when there are no
public sockets left. It retires idle flows and flows whose publication or
backend disappeared. `retired_flows` shows how many stopped forwarding and
still hold their translated tuple. The worker releases those ports after four
minutes for TCP or two minutes for UDP, measured from the flow's expiry or
retirement.

The NodePort section shows the map memory budget and the bytes set aside per
flow slot, including space for retired tuples. The startup budget determines
the default selector, network, and flow capacities. It also sets
`source_prefix_capacity`, the total number of prefixes the publisher can hold
across installed and staged rules.

The `Network` / `Load Balancer` section shows the overlay budget, the portion
available for backend arrays, and the limits on overlays, VIPs, and cached
flows. It also shows how many overlays are programmed and the live IPv4 and
IPv6 VIP and flow counts. This is the quickest way to confirm that
internal service VIP publication is active even when no public NodePort is
involved.

## Packet flow: NodePort curl

This is the path you exercise with `curl http://<node_ip>:<public_port>`.

1. Traffic arrives on the configured external interface, or on `lo` for a
   host-local curl.
2. `nodeport_tc_ingress` matches `dst=node_ip` and `dst_port=public_port`.
3. On a new connection, ingress reads the same healthy backend table as the
   bridge's internal VIP path. It saves the selected backend with the port
   assignment so later packets use the same destination.
4. Ingress rewrites the destination to the backend IP and port. It allocates a
   source port on the publisher's private address, then injects the frame
   into the bridge through the private endpoint's port.
5. `nodeport_tc_egress` intercepts the reply before it enters the private
   namespace. It restores the public and client addresses and ports. Local
   replies enter the host through the host-access interface. External replies
   use that interface as the input for the route lookup.

NodePort can use ports 1,024 through 65,535. It tries the client's port first.
If that port is in use, it skips full pages and finds a free bit in the first
page with space. Different backends can reuse a port because their replies
carry different addresses or ports. Retired flows keep their ports reserved
until the reuse delay ends.

For host-local IPv4 loopback curls, Mantissa also configures the host-access
interface with `accept_local=1`, `route_localnet=1`, and `rp_filter=0` so the
kernel accepts `127.0.0.0/8` NodePort replies. For IPv6, prefer publishing a
real local address on the chosen interface instead of `::1`; the IPv6 loopback
address does not have an equivalent `route_localnet` escape hatch.

## Running the service discovery + public endpoint demo

Prerequisites: Linux host, kernel with XDP+TC and BPF enabled, and `bpf-linker` (`cargo install --git https://github.com/aya-rs/bpf-linker bpf-linker`).

1. Optional: pre-create the network if you want to override the manifest's
   default auto-provisioned subnet:
   ```bash
   mantissa networks create \
     --name demo-network \
     --description "VXLAN + eBPF public endpoint demo" \
     --subnet 10.42.0.0/16 \
     --bpf-program vxlan_xdp@vxlan_xdp \
     --bpf-program bridge_xdp@bridge_xdp \
     --bpf-program bridge_tc_ingress@bridge_tc_ingress \
     --bpf-program bridge_tc_egress@bridge_tc_egress
   ```
2. Deploy the manifest:
   ```bash
   mantissa services run examples/service_discovery_demo.ron
   ```
   The command follows deployment progress until the service reaches `running`;
   use `--detach` if you want to inspect status separately with
   `mantissa services list`.
   The `PUBLIC` column currently shows the internal VIP used behind the public
   dataplane, not the final NodePort socket.
3. Pick one node IP:
   - `network.nodeport.ip` if set
   - otherwise the resolved IP from `network.advertise_addr`
4. From another host or from the node itself, curl the published NodePort:
   ```bash
   curl -sS http://<node_ip>:8000
   ```
5. Confirm eBPF load-balancing is active (repeat a few times; each new TCP connection should spread across replicas):
   ```bash
   for i in $(seq 1 10); do curl -sS http://<node_ip>:8000; echo; done
   ```

## Debugging cookbook

- Check the node-local NodePort runtime:
  - `mantissa info`
- Verify kernel interfaces exist and are up:
  - `ip link show <external-iface> lo mnt-br-<net> mvx-<net> mnhost-<net> mnhp-<net>`
- Verify the published socket resolves to the expected node:
  - `ip addr show <external-iface>`
  - `ip route get <node_ip>`
- Verify TC attachments:
  - `sudo tc filter show dev <external-iface> ingress`
  - `sudo tc filter show dev <external-iface> egress`
  - `sudo tc filter show dev lo ingress`
  - `sudo tc filter show dev mnhost-<net> ingress`
  - `sudo tc filter show dev mnhp-<net> ingress`
  - `sudo tc filter show dev mnhp-<net> egress`
- Inspect pinned overlay maps:
  - `sudo ls -la /sys/fs/bpf/mantissa/<network-uuid>/`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/LB_VIPS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/LB_BACKEND_SETS`
  - Use `sudo bpftool map dump id <backend-table-id>` to read a VIP's selected table.
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/LB_FWD`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/LB_REV`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/LB_RUNTIME_V4`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/LB_RUNTIME_V6`
- Inspect pinned NodePort maps:
  - `sudo ls -la /sys/fs/bpf/mantissa/nodeport/`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_VIPS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_VIPS_V6`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_BACKENDS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/FLOW_CLIENTS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/FLOW_PORTS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_PORT_PAGES`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_SOURCES`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_TC_FLOW_EVENTS`
- Inspect stats (sanity check that packets hit the programs):
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_TC_INGRESS_STATS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/nodeport/NODEPORT_TC_EGRESS_STATS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/BRIDGE_TC_INGRESS_STATS`
  - `sudo bpftool map dump pinned /sys/fs/bpf/mantissa/<network-uuid>/BRIDGE_TC_EGRESS_STATS`
- Verify VXLAN forwarding entries:
  - `bridge fdb show dev mvx-<net>`

## Supported scope, limits, and non-goals

- Public traffic supports IPv4 and IPv6 publication, plus TCP, UDP, and
  `tcp_udp`; `tcp` is the default when `public_protocol` is omitted.
- Each published VIP must have a usable `node_ip` in the same address family.
  For IPv6 publication, use a global or ULA address instead of a link-local
  address or `::1`.
- Fragmented IPv4 is not handled by the VIP or NodePort NAT datapaths.
- Mantissa does not currently translate ICMP errors for the VIP or NodePort NAT
  paths. TCP publication instead clamps SYN MSS to the effective host-access or
  overlay MTU before packets reach the backend. Published first fragments that
  match a VIP or NodePort selector are dropped explicitly, later fragments
  cannot be matched without reassembly, and UDP or other non-TCP traffic still
  relies on working PMTU and should avoid fragmentation on published traffic.
- `public_port + protocol` ownership is cluster-global while a service is still
  reserving that endpoint.
- Public reachability depends on node capability, routing, and operator-managed
  firewall policy.
- Best-effort interface autodetect is the default fallback when no explicit
  NodePort identity is configured, but production nodes should still set
  `network.nodeport.iface` explicitly and usually set `network.nodeport.ip` as
  well.
- Backends see the publisher's private address after NodePort translates a
  request.
- Mantissa does not currently provide cloud load balancer integration or full
  network policy enforcement.
- Security hardening remains intentionally minimal: XDP programs mainly perform
  sanity filtering, and deeper conntrack validation is not part of the first
  production NodePort release.
