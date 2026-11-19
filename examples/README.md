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

The example pulls BusyBox and a signed guest boot bundle from Zot at
`lima-mantissa-1.internal:5000`. The registry accepts anonymous pulls and pushes
on the Lima VM network over HTTPS.

Run setup from the Mantissa checkout on the Lima host to install Zot and its CA.
For an existing cluster, start all VMs first and reuse the original registry
state so setup can update each one with the same CA and signer.

```sh
./setup-dev-cluster.sh -n 3 -r "$PWD"
```

### Publish the signed boot bundle once

Run these commands on `mantissa-1` from the checkout if you need a development
boot bundle. The build packages the kernel and guest programs. The publish
command signs the bundle with the development key and prints the full
`@sha256:...` reference to use on all nodes.

```sh
settings="$HOME/.config/mantissa/dev-registry"
artifacts="target/guest/$(uname -m)"
./scripts/build-guest.sh build "$artifacts"
./scripts/build-guest.sh publish "$artifacts/oci" \
  "lima-mantissa-1.internal:5000/boot/development:$(uname -m)" \
  "$settings/boot-registry.json"
```

### Configure Mantissa on each node

On each node that will submit or run microVM workloads, configure the same
bundle in `/etc/mantissa/config.ron`. Replace `BOOT_BUNDLE_REFERENCE` with the
full reference printed by `publish` and use your Lima user's absolute home
directory for the public key. Remove any old `boot_credentials` entry when
updating a node. The preparation settings below allow time for a debug build
to prepare disks on first launch.

```ron
(
    runtimes: (
        microvm: (
            enabled: true,
            boot_bundle: Some("BOOT_BUNDLE_REFERENCE"),
            boot_signatures: (
                required: true,
                public_keys: [
                    "/home/USER.guest/.config/mantissa/dev-registry/boot-signing-key.pub",
                ],
            ),
            preparation_cpu_millis: 1000,
            preparation_memory_bytes: 268435456,
            startup_timeout_secs: 90,
            overhead: (
                generation: 1,
                guest_memory_bytes: 67108864,
                host_memory_bytes: 134217728,
                cpu_millis: 50,
                max_vcpus: 2,
            ),
        ),
    ),
    images: (
        registries: {
            "lima-mantissa-1.internal:5000": (
                certificate_authorities: [
                    "/usr/local/share/ca-certificates/mantissa-dev-registry.crt",
                ],
            ),
        },
    ),
)
```

Validate the file before starting Mantissa.

```sh
sudo mantissa --config /etc/mantissa/config.ron config validate
```

Start Mantissa with this config. For an existing cluster, restart the daemons
one at a time with their original state directories and master key passphrases
to keep their cluster identities. `services run` uses the submitting daemon's
boot bundle before it schedules the service.

### Publish BusyBox once

On `mantissa-1`, copy BusyBox to Zot if the tag is missing for your VM
architecture.

```sh
image=lima-mantissa-1.internal:5000/applications/busybox:1.37.0
docker pull busybox:1.37.0
docker tag busybox:1.37.0 "$image"
docker push "$image"
```

### Deploy the service

```sh
mantissa services run examples/firecracker_service.ron
mantissa services logs firecracker-demo --template client --tail 10
```

Mantissa prepares the guest disks at launch. The Docker client logs the
boot IDs it receives from the two Firecracker replicas over the VXLAN network.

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
docker build -t mantissa/codex-sandbox:0.163.0 \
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
