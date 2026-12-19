# CLI Reference

Common commands:

- `mantissa init` - bootstrap a standalone node (blocking until interrupted)
- `mantissa init --detach` - prompt if needed, start the local daemon in the background, and wait until it is reachable
- `mantissa status` - inspect local daemon pid, socket, health, and log paths
- `mantissa logs [-f] [--tail <n|all>]` - read or follow detached daemon logs
- `mantissa shutdown [--force]` - gracefully stop the local daemon process
- `mantissa init --master-key-passphrase-file <file>` - read the local master-key envelope passphrase from an owner-protected file
- `mantissa init --master-key-passphrase-fd <fd>` - read the local master-key envelope passphrase from an inherited file descriptor
- `mantissa init --reset-identity --state-dir <dir>` - reset copied node identity before bootstrap
- `mantissa token show` / `mantissa token rotate` - view or rotate join tokens
- `mantissa join --anchor <addr> --join-token <token>` - join an existing cluster
- `mantissa leave` - gracefully leave the cluster
- `mantissa nodes list [cluster-id]` - inspect known peers
- `mantissa nodes drain <node-id> [--reason <text>]` - fence a node and evacuate service work
- `mantissa nodes evict <node-id>` - retire a stopped or stale node identity
- `mantissa nodes status <node-id>` - inspect detailed drain progress and blockers
- `mantissa nodes resume <node-id>` - clear a maintenance fence
- `mantissa clusters list` - list known clusters and node counts
- `mantissa clusters name <cluster-id> <name>` - assign a friendly lineage name
- `mantissa clusters merge <source-cluster-id> <destination-cluster-id> [--depends-on <operation-id>]...` - merge one cluster lineage into another, optionally after earlier operations finish
- `mantissa clusters split --cluster <cluster-id> --by gpu-vendor --values NVIDIA,AMD` - split a cluster with simple filter values
- `mantissa clusters split --filter-per-gpu NVIDIA,AMD` - shortcut split by GPU vendor on the local active cluster
- `mantissa clusters split --interactive --left-name blue --right-name green` - interactive left/right node picker with hover details
- `mantissa tasks list --state running` - filter tasks by lifecycle state
- `mantissa tasks inspect <task> [--details]` - inspect task configuration, placement, and lifecycle diagnostics
- `mantissa tasks start <name> --image <img> --command <arg>...` - launch a task with default CPU and memory requests unless overridden
- `mantissa scheduler slots [peer-id] --details` - inspect reserved slots
- `mantissa services run <manifest>` - deploy a RON service manifest and follow service/task progress
- `mantissa services run <manifest> --detach` - submit a service deployment and print the service id
- `mantissa services run <manifest> --timeout 10m` - bound how long progress following waits
- `mantissa services list [--all]` - list services; `--all` (`-a`) includes stopped services, and autoscaled templates render as `api (3x, auto 2-8)`
- `mantissa services stop <name-or-uuid>` - request a service and all its replicas to stop
- `mantissa services inspect <name-or-uuid> [--details]` - show service configuration, rollout diagnostics, and replica progress
- `mantissa networks delete <name-or-uuid>...` - delete one or more networks
- `mantissa volumes create|import|list|inspect|status|restore|delete ...` -
  manage named local and replicated volumes
- `mantissa info` - emit local system and capacity diagnostics
- `mantissa config show|validate|path` - inspect configuration

For rollout fields and manifest examples, see `docs/service-rollouts.md`.
For autoscale policy fields and ownership, see `docs/service-autoscaling.md`.
For node drain behavior, see `docs/node-maintenance.md`.
For backup and restore behavior, see `docs/disaster-recovery.md`.
For volume semantics, see `docs/volumes.md`.
For cluster view operations, see `docs/cluster-views-and-operations.md`.

Workload CPU and memory are required admission fields. Ad hoc task, job, and
agent commands provide bounded defaults, but manifests and direct API payloads
must declare non-zero CPU and memory values. GPU requests remain optional.

Use `--cpu` and `--memory` to set resource quantities on `tasks start`,
`jobs run`, and `agents submit`:

```sh
mantissa tasks start demo --image alpine:3.20 --cpu 500m --memory 512MiB
mantissa volumes create --name data --capacity 10GiB
```

CPU accepts cores (`0.5`, `2`) or millicores (`500m`). Memory and volume
`--capacity` accept bytes without a suffix, decimal units (`MB`, `GB`), or
binary units (`MiB`, `GiB`; `Mi` and `Gi` also work). Units are case-sensitive:
`1GB` is 1,000,000,000 bytes and `1GiB` is 1,073,741,824 bytes. Decimal fractions
such as `1.5GiB` are accepted when they resolve to whole bytes. Quantities must
be positive and resolve to whole bytes or millicores; invalid or overflowing
values fail before submission. Volume expansion takes the new total capacity.

These flags replace `--cpu-millis`, `--memory-bytes`, and `--capacity-mb`.
Manifests and REST payloads keep their existing numeric fields and units.
CLI output uses millicores below one CPU, cores for larger requests, and
binary memory and storage units such as `512 MiB` and `1.5 GiB`. Byte displays
are rounded to one decimal place when needed.

`services stop` accepts an exact service name or a full UUID, just like
`services inspect`. It requests an asynchronous stop; use `services inspect`
to follow progress. Unknown services fail before a stop request is sent.

## Run commands in a temporary sandbox

Use `mantissa sandboxes` or `mantissa sbx` to run multiple commands in the
same [private workspace](sandboxes.md).

## Publish an agent snapshot

Use a sandboxed agent with `--filesystem-lifetime session` on a
[Firecracker worker](configuration.md#firecracker) with an
[approved guest](registry.md#select-a-firecracker-guest).
After a successful turn, run this command on the session's bound node.
The [cluster registry](registry.md) must be available.

```sh
mantissa agents snapshot "$session" --run-id "$saved_run" --name snapshots/review:dev-v1
```

The CLI prints the published image's immutable `cluster://` reference to
stdout. It prints the saved run ID and durable copy count to stderr.

Omitting `--run-id` selects the current `saved_run_id`, which can differ
from the last attempted run.
Omitting `--name` selects `snapshots/agents:<saved-run-uuid>`. If a reply
is lost, retry with the original `--run-id` and name. An existing tag
cannot be reassigned to another save.

Publishing copies the entire private disk, including any credentials or
deleted data it contains. Use a dedicated preparation session. Ordinary
turns only save locally. Closing the session leaves published snapshots
in the registry.

Mounted volumes stay outside the snapshot. For example, submit an agent
with `--workspace repo:/workspace:rw --workdir /workspace --allow-write`
to use an existing [replicated volume](volumes.md#drivers) named `repo`.
Each turn sees its current files, including writes from failed or cancelled
turns. The worker must be able to attach the volume. Replacing it or
rebuilding it with a new generation prevents a session restore.

## Start an agent from a snapshot

As an operator, pass the published snapshot to a new sandboxed Firecracker
agent with `--image`. This example uses the tag from the previous command.

```sh
mantissa agents submit reviewer --image cluster://snapshots/review:dev-v1 --execution-platform microvm --input "Review the implementation"
```

Mantissa resolves the tag once. For several children, pass the immutable
`cluster://snapshots/review@sha256:<digest>` printed by `mantissa agents snapshot`
to each submission. This works even if the tag is removed between submissions.

Each child gets a new session, a fresh process and its own writable copy of
the files. Supply the child's permissions, credentials and any command override
when submitting it. By default, every input starts from the published disk
and can run on a different worker.

Declare the child's mounts explicitly. Reusing `repo` shares its current
contents and requires exclusive access. To give each child its own copy
of a checkout, put the checkout on the parent's private disk before
publishing.

To keep a child's changes between turns, add `--filesystem-lifetime session`
on the worker that should keep its disk. Each successful turn replaces the
child's local save. `mantissa agents inspect` shows the starting image and
the child's `saved_run_id` separately.

## Registry credentials

After enabling the [OCI registry](configuration.md#oci-registry), an operator can issue a
repository grant through the local admin socket. This example issues a one-hour grant that
lets Docker read and publish the `apps/demo` repository.

```sh
mantissa registry token create --repository apps/demo --action pull --action push --expires-in 3600 |
    docker login --username mantissa --password-stdin registry.mantissa.localhost:6581
docker tag demo:1 registry.mantissa.localhost:6581/apps/demo:1
docker push registry.mantissa.localhost:6581/apps/demo:1
docker pull registry.mantissa.localhost:6581/apps/demo:1
```

The same commands work with `localhost:6581` or `127.0.0.1:6581`. Docker saves
credentials by registry address, so use the same address for login, push and pull.
Each node serves the cluster registry through its own listener. To pull on
another node, wait for the grant to appear in `mantissa registry token list`
there and log in on that node. In Mantissa manifests, use `cluster://apps/demo:1`.

The create command prints the login secret once on stdout and its grant ID on stderr. Use
`mantissa registry token list` to find the ID later and `mantissa registry token revoke <id>` to
invalidate the login and its access tokens. To rotate credentials, create a replacement grant,
update the publisher login, and revoke the old ID. Grants replicate within the active cluster
view. A member stops accepting a revoked grant when it receives the catalog update.
Deleting repository content requires a separate `delete` action.

See [Registry storage and availability](registry.md) for how Mantissa stores images and
serves them during node maintenance or outages.
