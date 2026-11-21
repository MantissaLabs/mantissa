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
}
