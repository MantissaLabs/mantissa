# mantissa-sandbox-policy

Sandbox policy types shared by the Mantissa daemon, clients, and runtimes.

`RuntimeSandboxPolicy` describes the restrictions for a workload. The
daemon passes the policy to the OCI runtime or Firecracker guest. For
[sandboxed GPU workloads](../../docs/gpu-setup.md#sandboxed-gpu-access),
the guest adds permissions for its assigned NVIDIA devices and driver.
`mantissa-sandbox-init` applies the resulting policy before each command.
[Sandbox helper and enforcement tests](../mantissa-sandbox/README.md)

## Policy Fields

- `working_directory` sets the directory where the command starts. The
  helper requires that directory to be readable.
- `filesystem` grants read, write, or read and write access to a file
  or directory. Paths are resolved inside the workload filesystem.
  A file rule grants access to that file alone.
- `network` allows or blocks network access. The policy defaults to
  `allow_all`.

A workload can supply this policy in its execution settings. In this
example, the command starts in `/workspace`, can read and write there,
and runs with network access blocked.

```ron
sandbox_policy: Some((
    working_directory: Some("/workspace"),
    filesystem: [
        (path: "/workspace", kind: directory, access: read_write),
    ],
    network: blocked,
)),
```

See the [job with a volume](../../examples/job_with_volume.ron) for a
complete workload manifest.

## Serialization

`encode_env_value` and `decode_env_value` transport the policy as RON
through `MANTISSA_SANDBOX_POLICY` for the enforcement helper. Enable the
`wire` feature for Cap'n Proto readers and writers used by workload RPCs.
The `openapi` feature adds schema metadata for the REST API.
