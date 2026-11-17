@0xc32bff0175684a51;

# Local recovery data for InstanceRecord entries whose backendKind is firecracker.
# The shared runtime schema stores these bytes without interpreting them.

struct FirecrackerState {
  stage @0 :FirecrackerStage;
  # Last durable operation, saved before host or guest side effects.

  name @1 :Text;
  # Runtime name used by workload reconciliation.

  labels @2 :List(InstanceLabel);
  # Workload ownership labels, never decrypted application configuration.

  uid @3 :UInt32;
  # Dedicated host user and group retained until cleanup completes.

  cid @4 :UInt32;
  # Dedicated vsock address retained with the host identity.

  applicationLease @5 :Data;
  # Private writable disk owned by the image service.

  bootIndex @6 :Text;
  # Signed boot index accepted with the workload.

  bootManifest @7 :Text;
  # Architecture-specific boot files used by this launch.

  executableDigest @8 :Text;
  # Verified jailed VMM executable, independent of later host upgrades.

  created @9 :Int64;
  # Creation time exposed by runtime inspection.

  guestPid @10 :UInt32;
  # Application PID inside the guest, never a host process target.

  exitCode @11 :Int32;
  # Application result, meaningful only when hasExitCode is set.

  hasExitCode @12 :Bool;
  # Distinguishes a successful application exit from a missing result.

  error @13 :Text;
  # Bounded recovery failure without application configuration.

  attempt @14 :UInt64;
  # Workload launch attempt that supplied this instance's private disk.

  guestBuild @15 :Text;
  # Supervisor build checked before reconnecting to a surviving guest.

  imageDigest @16 :Text;
  # Application identity retained even when its disk needs repair.

  hostBootId @17 :Data;
  # Host boot saved before spawn, including the crash window without a VMM PID.
}

struct InstanceLabel {
  key @0 :Text;
  # Label name used by runtime reconciliation.

  value @1 :Text;
  # Label value retained across daemon restarts.
}

enum FirecrackerStage {
  created @0;
  preparing @1;
  prepared @2;
  booting @3;
  configured @4;
  starting @5;
  running @6;
  stopping @7;
  stopped @8;
  removing @9;
  conflict @10;
}
