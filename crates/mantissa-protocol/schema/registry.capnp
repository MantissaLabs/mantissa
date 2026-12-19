@0xcaac96d760319ea0;

enum RegistryAction {
  # Permissions a registry client can request when obtaining an access token.

  pull @0;
  # List tags and read manifests and blobs.

  push @1;
  # Upload blobs and publish manifests under a digest or a new tag.

  delete @2;
  # Remove a tag or retire a manifest digest. Reclaiming files requires an admin.
}

struct RegistryGrantSpec {
  # A login can request access tokens only within this scope and lifetime.

  repositories @0 :List(Text);
  # Supply 1 to 32 exact repository names, such as team/reviewer.
  # Wildcards and tags are invalid.

  actions @1 :List(RegistryAction);
  # Grant at least one permission. Each applies to every listed repository.

  expiresAt @2 :UInt64;
  # Future Unix timestamp in seconds. At this time the registry rejects
  # both the login and any access tokens issued under it.
}

struct RegistryGrant {
  # The catalog omits the login secret and verifier from admin listings.

  id @0 :Data;
  # Pass this 16-byte UUID to revoke the login.

  spec @1 :RegistryGrantSpec;
  # Original permissions and expiry, including for a revoked login.

  revoked @2 :Bool;
  # Once a member observes revocation, it rejects even unexpired access tokens.
}

const imageImportChunkBytes :UInt32 = 262144;
# Maximum payload per read. The daemon rejects larger chunks before unpacking them.

interface ImageImportSource {
  # The daemon reads an OCI archive over the admin socket without a host path.

  read @0 () -> (data :Data);
  # Return the next chunk of at most imageImportChunkBytes bytes.
  # Only an empty chunk ends the archive.
}

struct ImportedImage {
  # The repository owner replies after the image holders save the release.

  reference @0 :Text;
  # Published cluster://repository:tag for use in workload specifications.

  digest @1 :Text;
  # SHA-256 digest of the primary manifest or index the tag resolves to.

  copies @2 :UInt16;
  # Number of durable copies the owner confirmed for this publication.
}

struct ListedImage {
  # Each visible tag gets a separate entry, even when several share a digest.

  reference @0 :Text;
  # One published cluster://repository:tag in the active view.

  digest @1 :Text;
  # Pin this manifest or index digest to keep using the image after tag removal.
}

enum ImageImportStage {
  # The source determines the first stage. Both paths save copies before
  # publishing the tag so clients can pull the image as soon as it appears.

  receivingArchive @0;
  # Read the caller's archive and unpack the OCI layout on the daemon.

  fetchingUpstream @1;
  # Download the image and its attached artifacts from the source registry.

  savingCopies @2;
  # Store blobs and manifests by digest before making the tag visible.

  publishingTag @3;
  # Ask the repository owner to bind the destination tag to the primary digest.
}

interface ImageImportProgress {
  # This callback is optional. The daemon continues the import if updates fail.

  update @0 (stage :ImageImportStage, bytes :UInt64, totalBytes :UInt64) -> ();
  # Byte counts apply to the current stage. Zero totalBytes means the size is
  # unknown. Use the import reply to determine whether publication succeeded.
}

struct GuestRelease {
  # Workers verify the signed Firecracker guest index before booting a workload.

  reference @0 :Text;
  # Immutable cluster://mantissa/guest@sha256:<digest> saved with the workload.

  digest @1 :Text;
  # SHA-256 digest of the signed index shared by all supported architectures.

  version @2 :Text;
  # Guest release version shared by both architecture builds.

  kernelVersion @3 :Text;
  # Linux version bundled with this release.

  signer @4 :Text;
  # Workers require this public key fingerprint or certificate identity and issuer.

  nvidiaDigest @5 :Text;
  # The signed companion index for GPU workloads, empty for a CPU-only release.
}

struct GuestSelection {
  # New microVM workloads use this selection. Existing workloads keep their digest.

  union {
    unset @0 :Void;
    # No release has been selected in this view.

    selected @1 :GuestRelease;
    # The catalog has both the selection and its matching approval.

    conflict @2 :Void;
    # Conflicting selections or approvals block new microVM submissions.
  }
}

struct GuestInstallSource {
  # Both sources must provide a signed guest index for ARM64 and AMD64.

  union {
    reference @0 :Text;
    # A version in the configured repository or an OCI reference pinned by digest.

    archive @1 :ImageImportSource;
    # Stream an offline OCI archive containing the guest index and its signature.
  }

  nvidiaArchive @2 :ImageImportSource;
  # The installer reads this companion only if the signed index requires it.
}

interface RegistryAdmin {
  # Local admins manage grants, import images, reclaim retired digests
  # and select the Firecracker guest for the active view.

  create @0 (spec :RegistryGrantSpec) -> (id :Data, secret :Text);
  # Save the verifier locally before returning the grant UUID and login secret.
  # The caller receives the secret only once.

  list @1 () -> (grants :List(RegistryGrant));
  # List grants known to this member in the active view, including revoked logins.

  revoke @2 (id :Data) -> (found :Bool);
  # Revoke the grant and its access tokens. The result is true even if this
  # member had already revoked the grant.

  checkRetirement @3 (images :List(Text)) -> (inUse :List(Text));
  # Check 1 to 16 retiring repository@digest references without deleting them.
  # Return the subset still in use only after every active member has replied.

  reclaimRetired @4 (images :List(Text)) -> ();
  # Recheck the batch for references before recording deletion on the image holders.
  # Holders remove unused files in the background after open downloads finish.

  importImage @5 (destination :Text, source :ImageImportSource, archiveBytes :UInt64, progress :ImageImportProgress) -> (image :ImportedImage);
  # Publish the streamed archive as repository:tag. Pass zero for archiveBytes
  # when the size is unknown. This count is used only for progress reporting.

  importUpstreamImage @6 (destination :Text, source :Text, progress :ImageImportProgress) -> (image :ImportedImage);
  # Fetch the source OCI reference using the daemon's registry credentials
  # and publish it under the destination repository:tag.

  guestStatus @7 () -> (selection :GuestSelection);
  # Report the active view's selection without downloading or installing a guest.

  installGuest @8 (source :GuestInstallSource, verificationKey :Text, ifUnset :Bool) -> (release :GuestRelease);
  # When ifUnset is true, reuse an existing selection without reading the source.
  # Otherwise verify the release and confirm its selection on the image holders.
  # Supply a PEM public key for this release only or leave verificationKey empty
  # to use the node's trust policy.

  listImages @9 (repository :Text, after :Text) -> (images :List(ListedImage), next :Text);
  # Leave repository empty to list all repositories. Start with an empty
  # `after` and pass each `next` cursor back as `after` in the same view.
  # A page can have no matching tags. Stop only when `next` is empty.
}
