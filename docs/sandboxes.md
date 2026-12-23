# Temporary sandboxes

Use a sandbox when several commands need the same private files and resource
reservation. The image supplies the tools. Mantissa ignores its entrypoint
and starts a restricted helper as the main process.

```sh
id=$(mantissa sandboxes create --image busybox:1.37.0 \
    --execution-platform microvm --cpu 1 --memory 512MiB --timeout 15m --wait)

mantissa sbx exec "$id" -- sh -c 'echo hello > message'
mantissa sbx exec "$id" -- cat message
mantissa sbx inspect "$id"
mantissa sbx terminate "$id"
```

The second command prints `hello`. Each exec starts a new process in
`/tmp`. The process inherits the image user and the same restrictions as
the helper. Its environment and working directory changes end on exit.
A failed command leaves the sandbox available. Use a shell explicitly
when you need shell expansion or redirection.

## Interactive terminals

Open a shell in a ready sandbox with `mantissa sbx shell "$id"`. The image
must provide `/bin/sh`. To choose another shell or run a terminal program,
supply its arguments after `--`.

```sh
mantissa sbx exec --tty "$id" -- /bin/bash -l
mantissa sbx exec -t "$id" -- python3
```

Each connection starts a new process in `/tmp` with the same user, policy,
files, GPU assignment and expiry as other commands. The terminal combines
stdout and stderr, forwards control keys and follows window changes on Unix.
If the image leaves `TERM` unset, Docker and the current Firecracker guest
use `xterm` for terminal programs. Use plain `sbx exec` for scripts that
need separate output streams.

Type `exit` at the shell prompt to finish. Ctrl-] or Ctrl-P followed by
Ctrl-Q disconnects the CLI. There is no session to reattach to. Firecracker
cancels the command on disconnect. For Docker, Mantissa tries to send
Ctrl-C and Ctrl-D. Programs can handle these keys differently or keep
running until the sandbox stops.
Terminate the sandbox to stop all of its processes and discard its files.

## Worker requirements

Choose `oci` for Docker or `microvm` for Firecracker. Mantissa requires the
selected platform and sandboxed isolation. The image must provide a real
`/tmp` directory writable by its configured user. The helper blocks network
access and limits writes to the workspace and runtime devices. Only trusted
administrators should have access to the [admin API](permissions.md#trust-boundary).

Docker workers need a current `mantissa-sandbox-init`. Firecracker workers
need a signed guest built with standalone sandbox support. A guest without
that capability can still run ordinary workloads.

Upgrade all participating nodes before creating sandboxes. Earlier binaries
cannot decode the new sandbox workload owner.

## Reserving GPUs

Use `--gpu-count` to reserve whole NVIDIA GPUs on one worker. For example,
this workspace needs one H100 with at least 70 GiB of device memory.

```sh
id=$(mantissa sbx create --image ghcr.io/org/inference:latest \
    --execution-platform oci --cpu 2 --memory 4GiB --wait \
    --gpu-count 1 --gpu-model H100 --gpu-min-memory 70GiB \
    --gpu-min-compute-capability 9.0)

mantissa sbx inspect "$id"
mantissa sbx exec "$id" -- nvidia-smi -L
mantissa sbx terminate "$id"
```

Only the count is required. The worker selects the devices and holds them
exclusively across commands, including idle time, until cleanup completes.
`inspect` shows the request and assigned host device IDs. Device numbers
inside the sandbox can differ. The network stays blocked.

Follow the [Docker setup](gpu-setup.md#sandboxed-docker-workloads) for
`oci`. For `microvm`, use [isolated GPUs and a signed NVIDIA guest](gpu-setup.md#sandboxed-gpu-access)
with both `sandbox_session` and `sandbox_gpu` support. A Firecracker worker
needs configured device capabilities to match hardware constraints.

## Lifetime and retries

`create` prints the full sandbox UUID when the worker confirms its assignment.
The default lifetime is 15 minutes, including admission and startup. Use
`--wait` to wait for readiness. Cancelling the wait leaves the deadline
unchanged. Use `mantissa sbx list` to find local replicas of sandbox records.
The list can lag. Inspect, exec and terminate contact the assigned worker.

| State | What the client can do |
| --- | --- |
| `starting` | Inspect progress or request termination. |
| `ready` | Run commands. |
| `stopping` | Wait for the worker to finish cleanup. |
| `failed` | Inspect the failure reason while cleanup is pending. |

If a create reply is lost, repeat the same options on the **same daemon**
with `--request-id <request-uuid>`. Each daemon keeps its own retry receipts
until 24 hours after expiry. Use a new request UUID for a new workspace.
A different daemon cannot recognize a previous submission.

A worker rejects new commands at expiry and requests cleanup. A stopped
daemon or a wrong host clock can delay cleanup. A lost runtime ends the
sandbox. Mantissa never restarts it with an empty workspace. Termination
discards private files and stops all processes. Keep persistent data
elsewhere.

Agent sessions remain under `mantissa agents`. Each input starts a run,
and the run's command determines its outcome. An idle session holds no
sandbox reservation.

## HTTP API

Use the same authenticated listener as other Mantissa REST operations.
Submit a JSON body to `POST /v1/sandboxes`.

```json
{
  "request_id": "495a18b0-a274-493e-a014-42e1240e2527",
  "execution_platform": "microvm",
  "image": "busybox:1.37.0",
  "resources": { "cpu_millis": 1000, "memory_mb": 512 },
  "timeout_secs": 900
}
```

Memory is in MiB. To reserve a GPU, add a `gpu` object to `resources`, for
example `"gpu": {"count": 1, "model": "H100", "min_memory": "70GiB"}`.
Responses report the requirements in `resources.gpu` and assigned worker
IDs in `gpu_device_ids`. Clients cannot supply device IDs.

Create returns 201 for a new assignment, 200 for a
recovered assignment, or 409 for conflicting use of a request UUID.
If the response is `503 admission_unknown`, retry on the submitting daemon
with the same request UUID.

| Endpoint | Behavior |
| --- | --- |
| `GET /v1/sandboxes` | Returns `items` in UUID order. Pass `next` as `after` for the following page. The default limit is 100 and the maximum is 500. |
| `GET /v1/sandboxes/{id}` | Returns current worker status. The `expires_at` field counts Unix seconds. |
| `POST /v1/sandboxes/{id}/exec` | Accepts `{"command":["cat","message"]}` and optional `stdin_base64`. Returns 409 before readiness. |
| `GET /v1/sandboxes/{id}/terminal` | Upgrades to a WebSocket and opens a new terminal. |
| `POST /v1/sandboxes/{id}/terminate` | Returns 202 after recording the stop or 204 after confirmed removal. |

HTTP exec accepts up to 1 MiB of decoded input and returns `exit_code`,
`stdout_base64`, `stderr_base64` and `truncated`. The two output streams
share a 1 MiB capture limit. The worker drains excess output so a full
pipe cannot block completion. A nonzero exit still returns 200.

If an exec connection breaks after dispatch, the command may have changed
files. Check the workspace before deciding whether to repeat it.
A worker outage returns 503. Inspect and exec return 410 for a known
removal and 404 for an unknown sandbox or another workload kind.

### Terminal WebSocket

Use the REST listener and its usual authorization header. A connection to
`/v1/sandboxes/{id}/terminal?width=120&height=40&shell=/bin/bash` starts
the named executable. All three parameters are optional. The defaults are
80 columns, 24 rows and `/bin/sh`. Dimensions must be positive.

Send binary input or the
[JSON messages used for exec](rest-api.md#tasks-logs-attach-and-exec).
Each client message can contain up to 64 KiB. Send a size change before the
input that depends on it.

```json
{"type":"resize","width":132,"height":48}
```

Decode `data_base64` from `frame` events on the `console` stream. Send
`close_input` for EOF in canonical mode. Normal completion delivers both
`end` and `result`. An admission failure after upgrade sends an `error`
and closes the connection.

Keep reading output while sending input. The
[WebSocket write limits](rest-api.md#tasks-logs-attach-and-exec) also apply
to sandbox terminals.

The terminal uses the existing admin API. It requires no SSH server or
published sandbox port. For a shared platform, keep the admin credential
on a trusted backend and verify each user's access to the requested sandbox
before forwarding a terminal connection. A sandbox UUID grants no access
by itself.
