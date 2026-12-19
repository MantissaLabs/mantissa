# Examples

Mantissa keeps service, job, and agent examples side by side because they
exercise different controller semantics on top of the same shared workload
layer.

Services keep long-lived replica sets running. Jobs run finite work to a
terminal result and may launch multiple workload attempts over time. Agent
sessions keep durable policy and workspace state while launching one or more
backing workload runs over time.

## Deploy the replicated service manifest

```sh
mantissa services run examples/replicated_service.ron
```

`services run` follows deployment progress until the submitted manifest reaches
`running`, showing task-template aggregates beneath the service line; add
`--detach` when you only want the service id and will inspect progress
separately.

This manifest defines two task entries:

- `echo` runs two replicas of a simple Alpine container emitting log lines with a 500m CPU / 128MiB request.
- `api` runs a single nginx replica requesting 300m CPU / 256MiB of memory.

Each task must use the `resources` block to express CPU in milli-cores and memory in MiB via the `memory_mb` field.

You can tweak the RON file to adjust container images, commands, or replica counts; deploy the updated service after stopping the previous deployment with `mantissa services stop <SERVICE_ID>`.

## Deploy the rollout strategy example

```sh
mantissa services run examples/rolling_update.ron
```

The command follows rollout progress and reports rollback or failure as a
non-zero CLI result.

This manifest shows the rollout and deployment timing surface:

- `parallelism`
- `order`
- `max_failures`
- `auto_rollback`
- `deployment.progress_deadline_secs`
- `deployment.healthy_deadline_secs`
- `deployment.min_healthy_secs`

See `docs/service-rollouts.md` for field semantics and defaults.

## Deploy the gang admission example

```sh
mantissa services run examples/gang_service.ron
```

This manifest opts the service into workload `gang` admission and starts
twenty replicas of the public `hashicorp/http-echo:1.0.0` image. The controller
admits the replicas as one service-generation group: either all twenty replicas
receive scheduler reservations and become runnable together, or the deployment
fails without leaving partial service workload rows. If you increase the number
of replicas beyond the resources and slots available on the cluster, the deployment
will fail without leaving partial service workload rows.

Use it as a quick smoke check after starting a local cluster:

```sh
mantissa services list
mantissa tasks list
```

## Deploy the autoscaled service example

```sh
mantissa services run examples/autoscaled_service.ron
```

This manifest starts an `api` template with two replicas and lets the service
controller move it between two and eight replicas based on local CPU and memory
usage signals. `mantissa services list` renders the policy compactly in the task
template column, for example `api (3x, auto 2-8)`.

See `docs/service-autoscaling.md` for the policy fields and distributed owner
model.

## Manually test an ingress pool

The ingress demo is meant for a three-node cluster. It keeps the backend, the
internal curl client, and the public ingress node separate so you can verify
service discovery and NodePort ingress independently.

Pick three node ids from:

```sh
mantissa nodes list
```

Label one node for the backend, one for the internal curl client, and one for
public ingress:

```sh
mantissa nodes labels <BACKEND_NODE_ID> --label mantissa.io/demo-role=backend
mantissa nodes labels <FRONTEND_NODE_ID> --label mantissa.io/demo-role=client
mantissa nodes labels <INGRESS_NODE_ID> --label mantissa.io/ingress=public-web
```

Apply the ingress pool and deploy the service:

```sh
mantissa ingress apply examples/ingress_public_web_pool.ron
mantissa services run examples/ingress_service_discovery_demo.ron
```

The service creates one `on_demand` VXLAN network, one backend replica, and one
frontend curl replica. The backend publishes port `8000` through the
`public-web` ingress pool, so only the labeled ingress node should become a
public target.

Inspect the public endpoint target:

```sh
mantissa ingress endpoints --service ingress-discovery-demo --pool public-web
```

When the endpoint is `ready`, curl the `TARGET` shown in that table from your
workstation or directly on the ingress node:

```sh
curl http://<INGRESS_NODE_IP>:8000/
```

The response should be the backend container hostname. The frontend task logs
should also show repeated successful curls against
`backend.ingress-discovery-demo.ingress-demo-network.svc.mantissa:8000`.

## Run a Firecracker service in Lima

Run setup from the checkout on a Lima host with nested virtualization.

```sh
./setup-dev-cluster.sh -n 3 -r "$PWD"
```

Setup downloads the signed guest and its public key from the GitHub release
specified in `guest/release.json`. It checks both files, caches them on the
host and copies them to `/usr/share/mantissa/images/` in each running VM.
If a VM is stopped, start it and rerun the same command.

If that version is unreleased, [use local files](#use-local-guest-files)
for the service example or rerun setup after the release. You can still
[test the guest from your checkout](#run-the-firecracker-tests-in-lima).

Setup enables the local registry in `/etc/mantissa/config.ron` on new VMs
and preserves existing configurations. Each VM trusts its own registry
certificate for Docker pushes and pulls through `registry.mantissa.localhost:6581`,
`localhost:6581` and `127.0.0.1:6581`. If setup replaces an older certificate,
restart Mantissa on that VM to load the new one.
Mantissa [detects Docker and Firecracker](../docs/configuration.md#workload-runtimes)
at startup. Neither runtime needs a Lima-specific configuration.

Build Mantissa once in a VM. The checkout and build output are shared with
the other VMs. Start Mantissa on each VM. On existing nodes, keep the
original state directories and passphrases.

```sh
cargo build -p mantissa-cli --bin mantissa
sudo mantissa init --detach
```

Join the other VMs to the cluster before seeding the example.
[Lima cluster setup](../README.md#local-cluster-experimentation-dev-cluster)

Run the seed script once from any joined node with the staged files. It
imports BusyBox from Docker Hub unless you supplied a local archive. It
selects the signed guest if the cluster has no guest. Rerunning the script
preserves a guest already selected by an operator.

```sh
./scripts/seed-firecracker-example.sh
mantissa services run examples/firecracker_service.ron
mantissa services logs firecracker-demo --template client --tail 10
```

The VM servers and Docker client pull the image from Mantissa. The client
logs the boot ID returned through the service name. To compare the replicas
directly, find the `web` task IDs and look up each task's IP in the network
attachments. Use the ID for `firecracker-demo-network` from `networks list`.

```sh
mantissa services tasks firecracker-demo --no-trunc
mantissa networks list
mantissa networks attachments <NETWORK_ID>
mantissa services exec firecracker-demo --template client --no-stdin \
  wget -qO- http://<REPLICA_IP>:8000/
```

### Use local guest files

Put `guest.oci.tar`, `guest-nvidia.oci.tar` and `guest-verification-key.pem` from a trusted release
in a directory of your choice. Save the release's `guest.sha256` there as
`SHA256SUMS`.

To run the service example offline, add a BusyBox 1.37.0 OCI archive for
ARM64 and AMD64 named `busybox.oci.tar`. Keep using the same archive for
that cluster. Mantissa rejects a different image index for an existing tag.
From the same directory, append its checksum before running setup.

```sh
shasum -a 256 busybox.oci.tar >> SHA256SUMS
```

From the checkout, pass the directory to setup with `-i` or set
`MANTISSA_FIRECRACKER_MEDIA` on the host. The `-i` flag takes precedence.

```sh
./setup-dev-cluster.sh -n 3 -r "$PWD" -i /path/to/files
```

Installing a guest without `busybox.oci.tar` removes the previous copy of
that archive from the VM. The next seed run imports BusyBox from Docker Hub.

### Run the Firecracker tests in Lima

Run the following command from `/mantissa` in a VM with KVM and Docker.
It builds the guest and sandbox helper for the VM's architecture from
your checkout. Rerun the same command after editing either program.

```sh
./scripts/run-firecracker-tests.sh
```

The first build downloads and compiles the guest kernel. Later runs reuse
the cached kernel until its build inputs change. If the guest requires a
different Rust version, the script uses rustup to install it for this build
and leaves your default toolchain unchanged.

The tests use temporary signing keys for local builds. They run without a
cluster and leave the cluster's selected guest unchanged.

To test the signed guest that Lima copied into the VM, run the same suite
with `--release-guest`. It verifies the archive with its public key before
booting. Set `MANTISSA_FIRECRACKER_MEDIA` to use a different directory
containing `guest.oci.tar` and `guest-verification-key.pem`.

```sh
./scripts/run-firecracker-tests.sh --release-guest
```

### Move an existing development cluster

Import the images and signed guests you still need while the old registry is
reachable. Check the digests, then redeploy workloads with the new references.
Keep the old registry's data until workloads and rollback targets using its
address have been removed. After the move, disable the old registry service
and remove its signing key from the workers.

## Start two Firecracker agents from one snapshot

Use the [signed guest](../docs/registry.md#select-a-firecracker-guest) and
[Firecracker workers](../docs/configuration.md#firecracker) with the
same CPU architecture. These examples run Mantissa agent sessions with
shell scripts in place of a model. The [default script](images/snapshot-agent/review.sh)
checks a file on each turn without an API key or network access. The
[image](images/snapshot-agent/Dockerfile) includes `/var/tmp` for the
writable sandbox and keeps the file in `/review` on the private disk.
The guest mounts `/tmp` in memory.

Build the image on a machine with the workers' architecture. Import it
once and start the [parent](firecracker_agent.ron) on the node that
should keep its private disk.

```sh
docker buildx build --provenance=false --output type=oci,dest=review.tar \
    examples/images/snapshot-agent
mantissa images import review.tar --as examples/snapshot-agent:1
mantissa agents run --file examples/firecracker_agent.ron
```

Use the returned session ID for `$parent` and run ID for `$saved_run`.
The first turn writes `prepared` to `review.txt`. Wait for the save
before publishing it on the same node.

```sh
mantissa agents wait "$parent" --run-id "$saved_run"
mantissa agents snapshot "$parent" --run-id "$saved_run" --name snapshots/demo:v1
```

The CLI prints the immutable image name. Use that name for `$image` in
both commands below. Each child gets a private copy even on the same
worker. Run the commands on different workers to exercise a remote
restore. Each child checks for `prepared` and replaces it with its own
session ID.

```sh
mantissa agents submit reviewer-a --image "$image" --execution-platform microvm \
    --filesystem-lifetime session --workdir /review --allow-write --input edit
mantissa agents submit reviewer-b --image "$image" --execution-platform microvm \
    --filesystem-lifetime session --workdir /review --allow-write --input edit
```

For each child, use its session ID for `$child` on the worker that
accepted it. The second argument to `input` is the expected file
content. The turn fails if it reads any other value.

```sh
mantissa agents wait "$child"
mantissa agents input "$child" "$child"
mantissa agents wait "$child"
mantissa agents logs "$child"
```

On the parent node, verify that the original file still holds `prepared`.

```sh
mantissa agents input "$parent" prepared
mantissa agents wait "$parent"
mantissa agents logs "$parent"
```

### Keep a replicated workspace separate from the snapshot

The [workspace example](firecracker_agent_replicated_volume.ron) uses the
same image. Its `command` selects the [workspace script](images/snapshot-agent/review-workspace.sh)
by its path inside the guest. Mantissa does not upload files from the
manifest directory.

This example needs three storage nodes. It creates a 64 MiB replicated
volume named `review-repo`. Use a fresh name if that volume already exists.
The first turn writes `prepared` on the private disk and `original` on
the volume. Use the new session ID for `$session`.

```sh
mantissa agents run --file examples/firecracker_agent_replicated_volume.ron
mantissa agents wait "$session"
mantissa agents snapshot "$session" --name snapshots/workspace:v1
mantissa agents input "$session" fail
mantissa agents wait "$session"
```

The last command reports exit code 7. The failed turn synced a change
to the volume before exiting. Check that the private file still contains
`prepared` and the mounted file now contains `modified`.

```sh
mantissa agents input "$session" modified
mantissa agents wait "$session"
mantissa agents logs "$session"
```

To test cancellation, send `cancel` as input. Wait for `ready` in
`mantissa agents logs "$session"` before running `mantissa agents cancel "$session"`.
The guest allows five minutes for cancellation. After the run ends,
repeat the check above with `cancelled` in place of `modified`.

A child starts with the image's default command and no volume. To run
the same check in a child, pass both `--command /usr/local/bin/review-workspace.sh`
and `--workspace review-repo:/review/repo:rw`. The volume allows one
writer at a time. For a child using `--filesystem-lifetime session`,
submit it on the volume's bound node while that node can serve it.

Close and delete each session on its own worker when finished. If
`agents delete` reports pending disk cleanup, retry it after the disk
is released. The volume has a separate [retention policy](../docs/volumes.md).

## Submit a simple finite job

```sh
mantissa jobs run --file examples/simple_job.ron
```

This manifest runs one short-lived Alpine container that prints two lines and
exits successfully. It is the smallest complete example of the declarative jobs
surface:

- top-level runtime selection through `execution_platform` and `isolation_mode`
- one shared execution template under `execution`
- controller-owned retry policy under `retry_policy`
- deployment deadlines under `deployment`

Once submitted, inspect the job with:

```sh
mantissa jobs list
mantissa jobs inspect <JOB_ID>
mantissa jobs wait <JOB_ID>
```

## Submit a retrying job

```sh
mantissa jobs run --file examples/retrying_job.ron
```

This manifest exits with a non-zero status on every attempt and asks the job
controller to retry three times with a five-second backoff. It is useful for
observing the controller-owned retry lifecycle:

- `pending` while reserving or launching an attempt
- `running` while one workload attempt is active
- `retrying` while waiting for the next backoff deadline
- `failed` when the retry budget is exhausted

Use `mantissa jobs inspect <JOB_ID>` to see the derived workload attempts
and the retry deadline, or `mantissa jobs logs <JOB_ID> -f` to follow the
active attempt directly from the jobs surface.

## Submit a job with a managed volume

```sh
mantissa jobs run --file examples/job_with_volume.ron
```

This manifest demonstrates the production-shaped job path where the client
auto-provisions declared job assets before submission:

- a managed local volume declared at the top level
- a mounted workspace under `execution.volumes`
- one named overlay network under `execution.networks`
- sandboxed OCI execution using the `oci-default` isolation profile

The job writes one file into `/workspace/output.txt`, prints it, and exits. The
declared volume uses `wait_for_first_consumer`, so the first scheduled attempt
binds it to the selected node at launch time.

## Operating submitted jobs

The jobs surface is meant to be operable without manually digging through
replicated workload rows for common tasks:

```sh
mantissa jobs inspect <JOB_ID>
mantissa jobs wait <JOB_ID>
mantissa jobs logs <JOB_ID> -f
mantissa jobs cancel <JOB_ID>
mantissa jobs delete <JOB_ID>
```

For a deeper explanation of how jobs map to workload attempts, how retries
work, and how the public jobs API relates to tasks and services, see
`docs/jobs.md`. For manifest deployment deadlines shared by services, jobs, and
agents, see `docs/deployment-deadlines.md`.

## Run a sandboxed Codex agent session

```sh
docker build -t mantissa/codex-sandbox:0.177.1 \
  examples/images/codex-sandbox
mantissa secrets create openai-api-key --value "$OPENAI_API_KEY"
mantissa agents run --file examples/codex_agent_nono.ron
```

This manifest shows the first real agent-shaped `nono` example:

- sandboxed OCI execution using the `nono-default` isolation profile
- one managed workspace volume mounted at `/workspace`
- file-backed OpenAI API key projection at `/run/secrets/codex-api-key`
- a Mantissa-owned Codex image with a pinned CLI version, non-root user, and
  image-owned entrypoint so the manifest does not need a shell command
- deployment deadlines for queued and bootstrapping agent runs

The example image lives at `examples/images/codex-sandbox/Dockerfile`. It uses
the official `node:<version>-trixie-slim` base, installs a pinned
`@openai/codex` version, switches to the non-root `node` user, preconfigures
Codex's writable state under `/var/tmp`, defaults the example to the cheaper
`gpt-6-luna` model, reads `CODEX_API_KEY` from the mounted secret file when
present, and launches `codex exec` from an image entrypoint when Mantissa
provides `MANTISSA_AGENT_INPUT`. The manifest also sets
`path_env_name: Some("CODEX_API_KEY_PATH")`, which is the preferred pattern
when a tool can consume a mounted secret path instead of a plaintext env
value. If you want a different model, set `CODEX_MODEL` in the agent manifest
environment. For a multi-node cluster, push the built image to a registry your
nodes can pull from and update `execution.image` accordingly.

Once submitted, stay on the agents surface to observe it:

```sh
mantissa agents list
mantissa agents inspect <SESSION_ID>
mantissa agents logs <SESSION_ID> -f
mantissa agents wait <SESSION_ID>
```

If `nono-default` is rejected at submission time, the node did not advertise
the sandboxed Docker contract at startup. See `docs/workloads-and-runtimes.md`
for the helper discovery requirements behind that profile.

### Replicated workspace

`codex_agent_nono_replicated_volume.ron` runs the same Codex agent with a
replicated ext4 volume named `codex-replicated-workspace`. It stores three
copies on different nodes and keeps the files between runs. The separate
volume name lets this example run alongside the local-workspace example.

This example requires three nodes with replicated storage available and enough
space for a 1 GiB volume on each node. Eligible workload nodes also need the
Codex image and the sandbox helper. Use the same image and API key setup above:

```sh
mantissa agents run --file examples/codex_agent_nono_replicated_volume.ron
mantissa agents wait <SESSION_ID>
mantissa volumes inspect codex-replicated-workspace
```

The first input writes `hello.txt` and runs `sync` so the write reaches storage.
The volume has one writer at a time. After that node is lost, a later run can
use a surviving replica once the storage controller has recovered a writable
volume and fenced the previous writer.

Agent runs do not automatically restart on another node after node loss.
Replication preserves workspace files, but does not resume a running Codex
process. To check workspace recovery in a test cluster, let the first run
finish, stop its workspace node, then queue another input on the session:

```sh
mantissa agents input <SESSION_ID> \
  "Read hello.txt, create recovered.txt confirming that the greeting was preserved, run sync, then print both files."
mantissa agents wait <SESSION_ID>
mantissa agents inspect <SESSION_ID>
mantissa volumes inspect codex-replicated-workspace
```
