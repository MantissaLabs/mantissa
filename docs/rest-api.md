# Local REST API

Mantissa exposes an optional local REST facade for programs that want ordinary
HTTP and JSON while the real node protocol remains Cap'n Proto.

The REST gateway is a local cluster-admin convenience API. It connects to the
same local daemon session as the CLI, so anyone who can reach it has the same
effective authority as a local Mantissa client.

## Trust Boundary

Default behavior is deliberately narrow:

- bind to `127.0.0.1:6579`;
- use the normal local daemon socket discovery path;
- require bearer auth with a daemon-owned local REST token;
- allow plain HTTP only on loopback binds;
- do not enable browser CORS.

Non-loopback REST binds fail closed unless server TLS and a client CA are
configured. That means a direct network listener requires HTTPS and mTLS before
the daemon starts. The bearer token is still required for authenticated REST
routes after the TLS handshake succeeds.

Use a dedicated REST client CA. If that CA can issue certificates for more than
one program or operator, pin the exact allowed client certificate fingerprints
with `--rest-client-cert-sha256`. Fingerprints are SHA-256 digests of the DER
client certificate and may be written as raw hex, `sha256:<hex>`, or
colon-separated hex pairs.

Do not expose this listener directly to the public internet without a private
network boundary and tightly managed client certificates. Prefer localhost,
SSH forwarding, a private WireGuard link, or a host-local sidecar for ordinary
automation.

Secrets routes can return decrypted secret payloads as base64. Treat REST access
as cluster-admin access.

Task, service template, job execution, and agent execution payloads must include
non-zero CPU and memory requests. The same values are used for scheduler
reservation and runtime limits, so omitting them is rejected instead of creating
an unbounded container. GPU requests are optional and accounted separately.

## Start The Daemon With REST

Start Mantissa with the embedded REST listener enabled:

```bash
mantissa init --detach --rest
```

The same setting can be environment-only:

```bash
MANTISSA_REST_ENABLED=true mantissa init --detach
```

The daemon generates and persists the REST token when REST support is enabled.
The token is local HTTP bearer auth for this facade. It is separate from the
join token used for cluster membership.

Show or rotate the token through the local client API:

```bash
mantissa rest token show
mantissa rest token rotate
```

Embedded REST can also be enabled with CLI flags:

```bash
mantissa init --detach \
  --rest \
  --rest-addr 127.0.0.1:6579
```

Binding REST to a non-loopback interface requires TLS and mTLS:

```bash
mantissa init --detach \
  --rest \
  --rest-addr 0.0.0.0:6579 \
  --rest-tls-cert /etc/mantissa/rest/server.crt \
  --rest-tls-key /etc/mantissa/rest/server.key \
  --rest-client-ca /etc/mantissa/rest/clients-ca.crt \
  --rest-client-cert-sha256 sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Configuration:

| Variable                           | Meaning                                                               |
| ---------------------------------- | --------------------------------------------------------------------- |
| `MANTISSA_REST_ENABLED`            | Start embedded REST from `mantissa init`.                             |
| `MANTISSA_REST_ADDR`               | Bind address, default `127.0.0.1:6579`.                               |
| `MANTISSA_REST_TLS_CERT`           | PEM server certificate chain for HTTPS.                               |
| `MANTISSA_REST_TLS_KEY`            | PEM server private key for HTTPS.                                     |
| `MANTISSA_REST_CLIENT_CA`          | PEM client CA bundle used to require mTLS.                            |
| `MANTISSA_REST_CLIENT_CERT_SHA256` | Comma-separated allowed mTLS client certificate SHA-256 fingerprints. |

The equivalent `mantissa init` flags are `--rest`, `--rest-addr`,
`--rest-tls-cert`, `--rest-tls-key`, `--rest-client-ca`, and repeatable
`--rest-client-cert-sha256`.

TLS certificates, private keys, client CA bundles, and fingerprint pins are
loaded when the REST listener starts. Restart the daemon after rotating any of
that material. Rotate the REST bearer token independently with
`mantissa rest token rotate`.

Use this shell helper for examples:

```bash
TOKEN="$(mantissa rest token show)"
REST=http://127.0.0.1:6579
AUTH=(-H "Authorization: Bearer $TOKEN")
```

For an mTLS listener, include the server CA and client certificate material:

```bash
TOKEN="$(mantissa rest token show)"
REST=https://mantissa-node.example.com:6579
AUTH=(-H "Authorization: Bearer $TOKEN")
TLS=(--cacert /etc/mantissa/rest/ca.crt \
  --cert /etc/mantissa/rest/client.crt \
  --key /etc/mantissa/rest/client.key)

curl -sS "${TLS[@]}" "${AUTH[@]}" "$REST/v1/health"
```

## Response Rules

REST response bodies use explicit JSON types, not raw Cap'n Proto JSON shapes.

- IDs are UUID strings.
- Enums and states are lowercase strings where practical.
- Binary payloads are base64.
- Empty optional protocol strings become JSON `null` where useful.
- Errors use a stable body:

```json
{
  "code": "bad_request",
  "message": "invalid task selector"
}
```

Malformed JSON, missing JSON content types, and unknown request fields return
this same error envelope.

Task log streaming uses newline-delimited JSON with content type
`application/x-ndjson`.

Task attach, exec and [sandbox terminals](sandboxes.md#terminal-websocket)
use WebSocket JSON text frames. Binary messages from the client supply raw
stdin bytes.

## Health

Check that the HTTP process is alive:

```bash
curl -sS "$REST/healthz"
```

Check that the gateway can authenticate and ping the local daemon:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/health"
```

## Nodes

List nodes:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/nodes"
curl -sS "${AUTH[@]}" "$REST/v1/nodes/$NODE_ID"
```

Inspect drain status, update labels, drain, resume, and evict a node:

```bash
NODE_ID=00000000-0000-0000-0000-000000000000

curl -sS "${AUTH[@]}" "$REST/v1/nodes/$NODE_ID/drain"

curl -sS -X PUT "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"labels":["role=worker","zone=west"],"remove":[],"replace":true}' \
  "$REST/v1/nodes/$NODE_ID/labels"

curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"reason":"maintenance","task_stop_timeout_secs":30}' \
  "$REST/v1/nodes/$NODE_ID/drain"

curl -sS -X POST "${AUTH[@]}" "$REST/v1/nodes/$NODE_ID/resume"
curl -sS -X DELETE "${AUTH[@]}" "$REST/v1/nodes/$NODE_ID"
```

## Clusters

List cluster lineages, raw views, and the local active view:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/clusters"
curl -sS "${AUTH[@]}" "$REST/v1/clusters/views"
curl -sS "${AUTH[@]}" "$REST/v1/clusters/current"
```

Show split candidates for the active view or a selected cluster lineage:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/clusters/split-candidates"
curl -sS "${AUTH[@]}" "$REST/v1/clusters/$CLUSTER_ID/split-candidates"
```

Fetch a known cluster operation:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/clusters/operations/$OPERATION_ID"
```

The protocol currently exposes operation lookup by id, not a retained operation
list route. REST mirrors that instead of inventing a registry read path.

## Jobs

Submit a finite job:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{
    "manifest": {
      "name": "hello-job",
      "execution_platform": "oci",
      "isolation_mode": "standard",
      "execution": {
        "image": "alpine:3.20",
        "command": ["sh", "-lc", "echo hello from REST"],
        "resources": {
          "cpu_millis": 250,
          "memory_mb": 128
        }
      },
      "retry_policy": {
        "max_retries": 0,
        "backoff_secs": 2
      }
    }
  }' \
  "$REST/v1/jobs"
```

List and inspect jobs:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/jobs"
curl -sS "${AUTH[@]}" "$REST/v1/jobs/$JOB_ID"
```

Cancel or delete a job:

```bash
curl -sS -X POST "${AUTH[@]}" "$REST/v1/jobs/$JOB_ID/cancel"
curl -sS -X DELETE "${AUTH[@]}" "$REST/v1/jobs/$JOB_ID"
```

## Services

Deploy a service:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{
    "manifest": {
      "name": "demo-service",
      "tasks": [
        {
          "name": "echo",
          "image": "alpine:3.20",
          "command": [
            "sh",
            "-lc",
            "while true; do echo demo-service; sleep 5; done"
          ],
          "replicas": 2,
          "resources": {
            "cpu_millis": 500,
            "memory_mb": 128
          }
        }
      ]
    }
  }' \
  "$REST/v1/services"
```

List, inspect, and stop services:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/services"
curl -sS "${AUTH[@]}" "$REST/v1/services?include_stopped=true"
curl -sS "${AUTH[@]}" "$REST/v1/services/demo-service"
curl -sS "${AUTH[@]}" "$REST/v1/services/demo-service/status"
curl -sS -X DELETE "${AUTH[@]}" "$REST/v1/services/demo-service"
```

Service lists exclude stopped services by default. Set `include_stopped=true`
to include retained stopped services, matching `mantissa services list --all`.
The `replica_count` field counts recorded assignments, which remain available
after stopping.

Both single-service GET routes return `ServiceDetail`: the same complete
configuration and replica progress snapshot used by `mantissa services inspect`.
They accept an exact service name or full UUID, including retained stopped
services. The list and delete routes return the compact `ServiceSummary`.

## Agents

By default each input starts with a fresh private filesystem. To continue
from the last successful turn, set `"execution_platform": "microvm"`,
`"isolation_mode": "sandboxed"` and `"filesystem_lifetime": "session"`
inside `manifest`. The accepting node runs every turn with Firecracker
and keeps the private disk. Send subsequent inputs, cancellation, close and
deletion requests to the node identified by `bound_node_id`. This field
is null for the default `run` lifetime.

Each turn starts a new process. Wait for the accepted `run_id` to succeed
before submitting more input. During `saving`, the worker verifies the
disk. Inspection exposes `saved_run_id` separately from `last_run_id`.
A failure or cancellation keeps the previous saved disk. Closing the
session releases it.

Firecracker accepts [replicated volumes](volumes.md#drivers) for either
lifetime. Each turn attaches the current volumes. A session restore fails
if a volume was replaced or rebuilt with a new generation. Failed and
cancelled turns can leave writes on those volumes. Closing the session
and publishing a snapshot leave their contents in place.

Use `POST /v1/agents/sessions/{session_id}/snapshots` on the bound
node to [publish a verified save](cli.md#publish-an-agent-snapshot).
This requires the REST operator token. The full disk can include sensitive
files. The session must be idle and `saved_run_id` must match its current
save. The optional `name` defaults to `snapshots/agents:<saved-run-uuid>`.

```json
{
  "saved_run_id": "522c645c-9fe5-4011-9799-a762de717059",
  "name": "snapshots/review:dev-v1"
}
```

The response includes the digest-pinned `reference`, `saved_run_id` and
the number of durable `copies`. Retry the same request after a timeout.
If the registry committed the tag, the reply can be recovered even after
the session advances or closes. Keep the session record until the request
is confirmed.

To [start a child](cli.md#start-an-agent-from-a-snapshot), send the returned
`reference` as `manifest.execution.image` in a new `POST /v1/agents/sessions`
request with the REST operator token. Set `manifest.execution_platform` to
`"microvm"` and keep the default sandboxed isolation. Supply the child's
own input and permissions. A tag is also accepted and resolves to a digest
at submission.

For `"filesystem_lifetime": "session"`, submit to the worker that should
keep the child's disk. If it rejects the binding, it may suggest another
eligible node. After a timeout, retry on the original node with the same IDs.

To retry a submission safely, supply a UUID in `session_id` alongside
`manifest` and a distinct `run_id` if there is an initial input. For later
inputs, send a new `run_id` and the idle session's `phase_version` as
`expected_version`. Reuse these values and the same input on retry.

The following commands submit and inspect a session with the default lifetime.

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{
    "manifest": {
      "name": "demo-agent",
      "execution": {
        "image": "ghcr.io/mantissa/demo-agent:latest",
        "resources": {
          "cpu_millis": 250,
          "memory_mb": 128
        }
      }
    }
  }' \
  "$REST/v1/agents/sessions"

curl -sS "${AUTH[@]}" "$REST/v1/agents/sessions"
curl -sS "${AUTH[@]}" "$REST/v1/agents/sessions/$SESSION_ID"
curl -sS "${AUTH[@]}" "$REST/v1/agents/sessions/$SESSION_ID/runs"
```

Send input, cancel, close, or delete a session:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"input":"continue"}' \
  "$REST/v1/agents/sessions/$SESSION_ID/input"

curl -sS -X POST "${AUTH[@]}" \
  "$REST/v1/agents/sessions/$SESSION_ID/cancel"

curl -sS -X POST "${AUTH[@]}" \
  "$REST/v1/agents/sessions/$SESSION_ID/close"

curl -sS -X DELETE "${AUTH[@]}" \
  "$REST/v1/agents/sessions/$SESSION_ID"
```

## Tasks, Logs, Attach, And Exec

Start a standalone task:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "sleepy",
    "image": "alpine:3.20",
    "command": ["sh", "-lc", "while true; do echo tick; sleep 1; done"],
    "cpu_millis": 250,
    "memory_bytes": 134217728
  }' \
  "$REST/v1/tasks"
```

Inspect a task by UUID, exact case-sensitive name, or unique UUID prefix:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/tasks/sleepy"
```

Stream logs:

```bash
curl -N -sS "${AUTH[@]}" \
  "$REST/v1/tasks/sleepy/logs?follow=true&tail=10"
```

Each line is one JSON event:

```json
{ "type": "frame", "stream": "stdout", "data_base64": "dGljaw0K" }
```

Decode `data_base64` to recover the original bytes. `stream` is one of
`stdout`, `stderr`, or `console`.

Attach and exec use WebSocket upgrade requests:

```bash
WS_AUTH="Authorization: Bearer $TOKEN"

websocat -H "$WS_AUTH" \
  "ws://127.0.0.1:6579/v1/tasks/sleepy/attach?stdin=true&stdout=true&stderr=true"

websocat -H "$WS_AUTH" \
  "ws://127.0.0.1:6579/v1/tasks/sleepy/exec?command=sh&command=-lc&command=id"
```

For an mTLS listener, use the same paths with `wss://` and configure the
WebSocket client with the same server CA, client certificate, and client key
used for `curl`:

```bash
websocat -H "$WS_AUTH" \
  "wss://mantissa-node.example.com:6579/v1/tasks/sleepy/attach?stdin=true&stdout=true&stderr=true"
```

Client-to-server text frames:

```json
{ "type": "input", "data_base64": "ZWNobyBoaQo=" }
```

```json
{ "type": "close_input" }
```

For sandbox terminals and exec with TTY and stdin enabled, send the new
width in columns and height in rows while input is open.

```json
{ "type": "resize", "width": 120, "height": 40 }
```

Server-to-client text frames:

```json
{ "type": "frame", "stream": "stdout", "data_base64": "aGkK" }
```

```json
{ "type": "result", "has_exit_code": true, "exit_code": 0 }
```

```json
{ "type": "end" }
```

```json
{ "type": "error", "message": "task stream session is closed" }
```

Exec sockets close after both the output stream has ended and the result
has been sent. Attach sockets close after the output stream ends. A worker
error closes either socket.

For attach, exec and sandbox terminals, send `close_input` to deliver EOF
and keep reading output. Disconnecting releases the session without sending
EOF. If the input queue stays full for five seconds, the server closes the
WebSocket with code `1013`. If an output write takes longer than five seconds,
the server drops the connection. Idle sessions have no write deadline.

Stop the task:

```bash
curl -sS -X POST "${AUTH[@]}" "$REST/v1/tasks/sleepy/stop"
```

## Networks, Volumes, And Secrets

Create a network:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"name":"demo-overlay","driver":"vxlan","subnet_cidr":"10.240.0.0/16"}' \
  "$REST/v1/networks"
```

Inspect network peers and workload attachments:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/networks"
curl -sS "${AUTH[@]}" "$REST/v1/networks/$NETWORK_ID"
curl -sS "${AUTH[@]}" "$REST/v1/networks/$NETWORK_ID/peers"
curl -sS "${AUTH[@]}" "$REST/v1/networks/$NETWORK_ID/attachments"
```

Delete a network by exact, case-sensitive name or UUID:

```bash
curl -sS -X DELETE "${AUTH[@]}" "$REST/v1/networks/demo-overlay"
```

The response is `{"deleted":1}`. Unknown networks return `404`; networks with
active workload attachments return `409`.

Create a managed local volume:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"name":"demo-data","initial_capacity_bytes":1073741824}' \
  "$REST/v1/volumes"
```

Create, retain, restore, or permanently remove a replicated volume:

```bash
curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"name":"demo-replicated","driver":"replicated","initial_capacity_bytes":1073741824}' \
  "$REST/v1/volumes"
curl -sS -X DELETE "${AUTH[@]}" "$REST/v1/volumes/demo-replicated"
curl -sS -X POST "${AUTH[@]}" \
  "$REST/v1/volumes/demo-replicated/restore"
curl -sS -X POST "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d '{"capacity_bytes":2147483648}' \
  "$REST/v1/volumes/demo-replicated/expand"
curl -sS -X DELETE "${AUTH[@]}" \
  "$REST/v1/volumes/demo-replicated?delete_data=true"
```

Expansion is asynchronous and expand-only. `capacity_bytes` is the desired total
size, not bytes to add. Inspect the volume to follow desired, replicated,
device, and filesystem capacity as reconciliation completes.

Create a secret:

```bash
SECRET_VALUE="$(printf 's3cr3t' | base64)"

curl -sS "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"demo-token\",\"plaintext_base64\":\"$SECRET_VALUE\"}" \
  "$REST/v1/secrets"
```

Fetch the current secret version:

```bash
curl -sS "${AUTH[@]}" "$REST/v1/secrets/demo-token"
```

## Current Scope

Exposed now:

- health;
- nodes list/get/drain-status/labels/drain/resume/evict;
- clusters list/views/current/split-candidates/operation lookup;
- agents session and run lifecycle;
- jobs list/submit/get/cancel/delete;
- services list/deploy/get/status/delete;
- networks list/create/get/peers/attachments/delete;
- volumes list/create/import/get/status/restore/delete;
- tasks list/start/get/logs/attach/exec/stop;
- secrets list/create/update/get/delete;
- scheduler summary.

Not exposed:

- node-to-node gossip or anti-entropy internals;
- scheduler lease prepare/commit/abort;
- peer bootstrap or join-token rotation;
- cluster operation listing without an operation id;
- public internet API guarantees;
- fine-grained RBAC.

REST is a convenience facade over the Cap'n Proto local admin session. Keep
Cap'n Proto as the internal protocol and add reusable typed client functions
when a new REST route needs behavior that is currently CLI-only.
