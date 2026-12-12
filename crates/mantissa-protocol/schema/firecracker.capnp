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

  bootReference @6 :Text;
  # Repository and signed index digest approved for the workload.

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
  # Original workload launch attempt that owns this instance's private disk.

  guestBuild @15 :Text;
  # Supervisor build checked before reconnecting to a surviving guest.

  imageDigest @16 :Text;
  # Application identity retained even when its disk needs repair.

  hostBootId @17 :Data;
  # Host boot saved before spawn, including the crash window without a VMM PID.

  networks @18 :List(FirecrackerNetwork);
  # Reserved TAP attachments and the kernel links opened by this boot.

  egress @19 :FirecrackerEgress;
  # Host routing policy retained with the launch so adoption cannot broaden access.

  volumes @20 :List(FirecrackerVolume);
  # Generations potentially claimed by this launch, saved before asking storage for a device.

  retryCount @21 :UInt64;
  # Policy retries that kept this disk. Added to the original attempt to identify the current launch.

  awaitingStart @22 :Bool;
  # The host has yet to send an application start request for this boot.

  tty @23 :Bool;
  # Whether the main process uses a controlling terminal, including after daemon recovery.

  startupFailed @24 :Bool;
  # Startup exceeded its deadline. Recovery must remove this boot before it can run.
}

struct FirecrackerVolume {
  volumeId @0 :Data;
  # 16-byte UUID of the replicated volume referenced by the workload.

  generation @1 :UInt64;
  # Exact storage generation to verify or release during instance recovery.
}

struct FirecrackerEgress {
  networkId @0 :Data;
  # Declared overlay selected for the guest's default route.

  uplink @1 :Text;
  # Host interface to which the forwarding policy confines outbound traffic.

  destinations @2 :List(Text);
  # Destination CIDRs reachable through that uplink.
}

struct FirecrackerNetwork {
  networkId @0 :Data;
  # 16-byte UUID of the overlay that the guest joins.

  attachmentId @1 :Data;
  # 16-byte UUID of the reservation used to name the host TAP.

  address @2 :Text;
  # Reserved guest IPv4 or IPv6 address enforced by the TAP source filter.

  prefix @3 :UInt8;
  # Subnet prefix length in bits used for the guest's connected route.

  mac @4 :Text;
  # Ethernet address shared by the Firecracker NIC and the TAP source filter.

  mtu @5 :UInt32;
  # Maximum IP packet size in bytes applied to both the guest NIC and host TAP.

  resolver @6 :Text;
  # Host access address for DNS and the default route when egress is enabled.

  linkIndex @7 :UInt32;
  # Zero until the host provisions the TAP. A new index requires a new VM boot.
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
  configuring @11;
  # The verified supervisor is ready and is applying workload configuration.

  awaitingFlush @12;
  # The application exited successfully. Guest stop must still confirm the filesystem flush.

  flushed @13;
  # Recovery can finish stopping this VMM and retain its private disk.
}
