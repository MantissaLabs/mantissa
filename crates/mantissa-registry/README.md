# mantissa-registry

Local image storage and OCI registry endpoints for Mantissa.

Each node opens a `ContentStore` for the image data it keeps on disk. The
store saves files by SHA-256 digest and uses Redb to record which
repositories can read each file. Repositories can share identical bytes
while keeping their tags and permissions separate.

## Storage and HTTP

- `store` keeps repository membership, manifests, tags, and OCI referrers.
  It serves the original bytes, so a manifest keeps the same digest when
  a client pulls it.
- `upload` saves resumable uploads and checks the digest before making
  the file available. The store limits repository size and concurrent
  transfers and reserves free space for the node.
- `oci` serves image pulls and pushes, tag listings, and referrer
  lookups. The daemon's HTTPS listener checks repository grants for
  pull, push, and delete operations.

## Cluster Integration

The Mantissa daemon supplies a `ClusterHandler` to route authorized
requests to image holders, the nodes that keep durable copies. The daemon
also owns the replicated catalog, image placement, and retirement
decisions. Use `ContentStore` for local storage operations and the daemon
API for changes that must reach the whole cluster.
[Cluster registry implementation](../../src/server/registry_cluster.rs)

To publish or pull through a running cluster, see
[registry configuration](../../docs/configuration.md#oci-registry),
[registry credentials](../../docs/cli.md#registry-credentials), and
[image import](../../docs/registry.md#import-an-image).

Use a new tag to publish a different image. A published cluster tag
cannot be moved to another digest.

## Local Testing

From the repository root, start a temporary registry on loopback.

```sh
cargo run -p mantissa-registry --example oci_registry -- 6582
```

This example accepts requests without credentials and uses temporary
storage. In a second terminal, check the listener with
`curl --fail http://127.0.0.1:6582/v2/`. Press Ctrl+C in the first terminal
to stop it and remove its data.

The crate tests cover local storage, HTTP operations, and authorization.

```sh
cargo test -p mantissa-registry
```
