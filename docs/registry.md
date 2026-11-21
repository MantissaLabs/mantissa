# Registry storage and availability

An image holder is a cluster member assigned to store a durable copy of an
image repository. Mantissa transfers images between members over the existing
peer port. Clients can publish or pull images through any enabled OCI
listener. [Registry settings](configuration.md#oci-registry) ·
[Registry credentials](cli.md#registry-credentials)

## Starting a cluster

A new cluster can accept pushes using the storage nodes it has. With a
replica target of three, a one-node cluster can store the first copy.
Mantissa copies existing images to a second and third image holder as
eligible nodes become ready.

Once enough eligible nodes are available to meet the target, Mantissa
requires that number of copies for new pushes in the active cluster view.
When an image holder goes offline, clients can still pull from a surviving
image holder. A push can return `503 Service Unavailable` until the required
copies can be stored again.

## Repair and maintenance

Image holders begin checking stored files at startup and repeat those checks
in the background. If a file is missing or damaged, Mantissa tries another
image holder and verifies the replacement bytes before installing them.

When an image holder fails or starts draining, Mantissa can restore the
required copy count if an image holder survives and enough eligible nodes
are available. Mantissa copies the repository, catches up with writes
accepted during the transfer, and verifies the copies before activating
the replacement. The previous image holder keeps its files for recovery.
[Node maintenance](node-maintenance.md)

## Image downloads

When several clients request the same image layer before it is cached,
Mantissa can route those requests through up to eight nodes in a large
cluster. Each of those nodes downloads and verifies the layer once for its
waiting clients. Each request still requires pull permission and the layer
must belong to the requested repository.
Only durable copies kept by image holders count toward the replica target.

## Resuming uploads

Mantissa discards unfinished uploads after 24 hours of inactivity. Each
successfully saved chunk restarts the timer. When an upload expires, Mantissa
deletes its temporary file. The client then has to start a new upload.

A completed blob can expire 24 hours after its last upload or mount.
Mantissa checks for manifest references, open downloads, and pending
publications before removing it. When another repository still owns the
same bytes, Mantissa keeps the file for that repository.

## Removing an image tag

An OCI registry client with `delete` permission can remove a tag. The name
disappears from pulls and tag listings. Clients that saved the image digest
can still pull the image by that digest. The removed tag stays reserved,
so future pushes to that tag return a conflict.

## Retiring an image digest

Send `DELETE /v2/<repository>/manifests/<digest>` with a grant that has
`delete` permission. Mantissa marks the digest for retirement in that
repository. New workloads cannot use it there. Workloads that already
saved the digest can still download the image for a restart or retry.

Once every image holder has saved the retirement request, each one waits
for workload submissions already in progress on that node. Mantissa
acknowledges retirement after those submissions finish.

Run `mantissa registry check-retirement <repository>@<digest>` to check
saved references to a retiring image. Pass up to 16 images to check them
together. Each member checks tasks, services and their rollback templates,
jobs, agent sessions and runs, and its configured Firecracker guest.
References with the same repository name and digest count even when they
use a different registry address.

The command reports an incomplete check if a member is unavailable or
still syncing with the cluster. A syncing member rejects new workload
submissions and image checks for new workloads. Existing workloads can
still pull their saved digests. The retirement report is read-only.
