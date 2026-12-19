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

## Agent snapshots

Repositories under `snapshots/` are reserved for [agent snapshots](cli.md#publish-an-agent-snapshot).
Only an operator on the bound node can publish a saved disk. Standard image
imports and OCI pushes cannot write to those repositories. OCI pulls and
deletions still require the corresponding repository grant.

Each snapshot contains an encrypted configuration and one encrypted,
compressed filesystem layer. The configuration identifies the workload,
task epoch and launch attempt that produced the disk. The manifest
contains a digest that identifies retries without decrypting the
configuration. The default tag includes the saved run ID.

Only the private disk is published. Replicated volume data, mount
assignments and writer grants stay out of the image. A child must request
each volume it needs and acquire its own writer grant at launch.

Each holder records the configuration's master key ID with the published
digest. Rotation keeps that key available to new workers until the digest
is deleted. Removing a tag or retiring the digest still allows existing
children to read the snapshot.

Before a split or merge, members check that they can open the keys for
the snapshots in their view. A joining worker receives grants for these
keys from its anchor. If the anchor lacks a key, the join fails before
registration and the worker can retry with a different anchor. Back up
the cluster master keys with the registry. A lost key can make every
copy of a snapshot unreadable.

When an operator [starts a child](cli.md#start-an-agent-from-a-snapshot),
Mantissa checks the manifest and encrypted configuration at submission.
After reservation, the selected worker downloads the layer on a cache miss,
decrypts it and verifies the disk before caching it read-only. Each launch
gets a private copy. Protect the worker's storage because the cached disk
and private copies contain plaintext.

Removing the tag leaves accepted sessions pinned to the same digest.
[Retiring the digest](#retiring-an-image-digest) blocks new sessions.
Existing sessions and their retained run history keep the image in use
until deletion.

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
jobs, agent sessions and runs, and the selected Firecracker guest.
References with the same repository name and digest count even when they
use a different registry address.

The command reports an incomplete check if a member is unavailable or
still syncing with the cluster. A syncing image holder waits for the
catalog before serving images. Existing workloads can pull their saved
digests from other image holders that have finished syncing. The retirement
report is read-only.

Run `mantissa registry reclaim-retired <repository>@<digest>` to finalize
deletion. Mantissa checks saved references again and requires the image
holders to agree on the repository's placement. A parent index or an
attachment can still keep a digest in use. For a Mantissa image signature,
include the retiring image and its signature in the same batch. Mantissa
checks whether the signed image is still in use before removing the signature.

Once the image holders have saved the deletion, the digest can no longer
be pulled or published in that repository. Image holders remove the files
in the background after open downloads finish. Cleanup resumes after a
restart. Image holders keep any bytes another repository still uses.
The catalog keeps the deletion record so an older
publication cannot restore access to the deleted image.

If a batch is interrupted, run the same command again. A batch that removes
an image and its signature may need a second run after the image holders
remove the signature's reference. Mantissa keeps the deletion decisions it
has already saved.

## Import an image

Run the import from a cluster member with access to the local admin socket.
The source can be an upstream OCI reference, an OCI tar archive, or a
directory containing `oci-layout`, `index.json`, and the digest-named blobs.
If `index.json` lists multiple entries, it must name one primary image.
The other entries must be attached to that image or one of its manifests.

```sh
mantissa images import ./busybox.oci.tar --as examples/busybox:1.37.0
mantissa images import ghcr.io/team/reviewer:v3 --as agents/reviewer:v3
```

Mantissa verifies the full image and its attached artifacts before publishing.
It saves the exact manifest bytes on the image holders and publishes the tag
last. Progress on stderr shows the transfer, saving copies, and publishing the
tag. In a terminal it also shows byte counts. The command prints the cluster
reference, digest, and durable copy count on stdout when the import succeeds.

Upstream imports use the daemon user's registry credentials. Importing a
private image makes the copied release available to workloads in this cluster.
Use the returned `cluster://` reference in a workload manifest. For Docker,
the engine must trust the registry listener's certificate. A remote Docker
Engine needs a reachable `registry.advertised_url` on the worker.

## List published images

Run `mantissa images list` from a cluster member to find published tags and
their exact digests. Pass a repository name to show only its tags.

```sh
mantissa images list
mantissa images list examples/busybox
```

The list uses the member's active registry catalog. A tag published on another
member can take a moment to appear. Removed, retired, and conflicting tags
are omitted because they cannot be used for a new deployment.

## Split and merge

A split preview lists the repositories each child inherits. During a split,
Mantissa pauses registry writes and keeps existing digests available for
pulls. It verifies the copies required by each child's repository placement
before switching views. If a child cannot store enough verified copies, the
split stops and names the affected repository. Release and deletion records
go to every child. Create new external registry grants after the split.

Before merging two views, Mantissa checks the catalogs and repository files
in both views. It reports conflicting tags, conflicting Firecracker guest
selections, and images deleted in one view that are still available in the
other. A repository published independently on both sides needs a verified
image holder set that can already serve all its releases and tags. The merge
stops if neither side has that complete set.

The merge also stops if either view's registry snapshot or the combined
catalog exceeds the 4 MiB transfer limit.

## Recovering a registry

Back up the entire state directory using the offline or atomic snapshot
procedure. Restore with `mantissa init --restore-registry` so the node learns
current deletion records before it serves images. Mantissa verifies its
local image copies and rebuilds missing repository indexes from surviving
image holders. [Backup and disaster recovery](disaster-recovery.md)

## Select a Firecracker guest

[Mantissa detects Firecracker](configuration.md#firecracker) on each worker.
Install a guest once for the cluster. With the official Mantissa release,
set `VERSION` to the guest version to download from `ghcr.io/mantissalabs/guest`.

```sh
mantissa guest install "$VERSION"
mantissa guest status
```

The signed standard index pins the digest of `ghcr.io/mantissalabs/guest-nvidia`.
The daemon imports both images on the cluster's registry holders, even
when the installing node has no GPU. Each worker fetches the boot files
for its workload and architecture. The NVIDIA archive adds about 850 MiB
across both architectures.

For offline installation, place `guest.oci.tar` and `guest-nvidia.oci.tar`
from the same GitHub release together. Pass the standard archive to the CLI.

```sh
mantissa guest install ./guest.oci.tar
```

The daemon verifies both signatures with the same signer, checks the boot
files for AMD64 and ARM64, and waits for all image holders to confirm both
approvals. A single selection switches new workloads to the pair. A missing
or mismatched companion leaves the previous selection in place. Existing
workloads keep their saved digest. Pass `--if-unset` to keep an existing
selection when setting up a cluster.

Custom standard indexes can omit the companion. Such a release supports CPU
workloads only. GPU submissions then fail before placement. The previously
published 0.7.0 guest does not include NVIDIA drivers.

Official binaries include the guest verification key. A daemon built from
source needs a trusted public key or an operator signing policy. Use
`--verify-with` to supply a trusted ML-DSA-65 public key in PEM format
for a single installation.

```sh
mantissa guest install ./guest.oci.tar --verify-with ./guest-verification-key.pem
```

To use your own registry for version lookups, set
`runtimes.microvm.boot_release_repository`. Mirror the signed companion
in the same namespace with `-nvidia` appended to the repository name.
An explicit OCI reference must be pinned by digest. Configuring `runtimes.microvm.boot_signatures` replaces
the bundled trust policy. A key passed with `--verify-with` takes precedence
for that installation.

Each platform archive also includes the standalone `mantissa-guest` program
for custom images. It is the same static executable that the build tool
names `mantissa-guest-init` and installs as the guest's init process. A
bootable guest also needs the kernel, initramfs and signed OCI metadata.
See [building a custom guest](../crates/mantissa-guest-build/README.md).
