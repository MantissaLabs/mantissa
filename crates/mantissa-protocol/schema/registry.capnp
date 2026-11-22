@0xcaac96d760319ea0;

enum RegistryAction {
  pull @0;
  push @1;
  delete @2;
}

struct RegistryGrantSpec {
  repositories @0 :List(Text);
  actions @1 :List(RegistryAction);
  expiresAt @2 :UInt64;
  # Absolute Unix timestamp in seconds.
}

struct RegistryGrant {
  id @0 :Data;
  # UUID represented by its 16 bytes.
  spec @1 :RegistryGrantSpec;
  revoked @2 :Bool;
}

const imageImportChunkBytes :UInt32 = 262144;

interface ImageImportSource {
  # Reads the caller's archive over the admin connection without sending host paths.
  read @0 () -> (data :Data);
  # Returns at most imageImportChunkBytes bytes. An empty chunk ends the archive.
}

struct ImportedImage {
  reference @0 :Text;
  digest @1 :Text;
  copies @2 :UInt16;
}

struct GuestRelease {
  reference @0 :Text;
  digest @1 :Text;
  version @2 :Text;
  kernelVersion @3 :Text;
  signer @4 :Text;
}

struct GuestSelection {
  union {
    unset @0 :Void;
    selected @1 :GuestRelease;
    conflict @2 :Void;
  }
}

struct GuestInstallSource {
  union {
    reference @0 :Text;
    archive @1 :ImageImportSource;
  }
}

interface RegistryAdmin {
  # Manages grants and image retirement through the local admin socket.

  create @0 (spec :RegistryGrantSpec) -> (id :Data, secret :Text);
  # Returns the login secret once, after its verifier is durable.

  list @1 () -> (grants :List(RegistryGrant));
  # Returns grant metadata for the active view.

  revoke @2 (id :Data) -> (found :Bool);
  # Invalidates the grant and any short-lived access tokens it issued.

  checkRetirement @3 (images :List(Text)) -> (inUse :List(Text));
  # Checks retired repository@digest references across the active view.
  # Returns a read-only report once every active member has confirmed the batch.

  reclaimRetired @4 (images :List(Text)) -> ();
  # Confirms deletion of retired repository@digest references before local file cleanup.

  importImage @5 (destination :Text, source :ImageImportSource) -> (image :ImportedImage);
  # Publishes an OCI archive and returns only after its release tag is durable.

  importUpstreamImage @6 (destination :Text, source :Text) -> (image :ImportedImage);
  # Copies an upstream OCI reference using the daemon's registry credentials.

  guestStatus @7 () -> (selection :GuestSelection);
  # Returns the selected guest or the condition blocking admission.

  installGuest @8 (source :GuestInstallSource, verificationKey :Text, ifUnset :Bool) -> (release :GuestRelease);
  # Verifies and selects a guest and confirms its approval on the image holders.
}
