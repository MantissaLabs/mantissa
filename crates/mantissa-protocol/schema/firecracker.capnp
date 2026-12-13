@0xc32bff0175684a51;

using import "images.capnp".VolumeGeneration;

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

  volumes @20 :List(VolumeGeneration);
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
  # The host saves these stages so recovery can inspect a surviving VM before
  # starting an application, releasing its devices or keeping its disk.

  created @0;
  # The host has reserved the instance identity and disk. The VMM has yet to start.

  preparing @1;
  # The host is preparing drives and starting Firecracker in its jail.
  # If the host crashed before saving the process identity, recovery must
  # locate the VMM before releasing any devices.

  prepared @2;
  # The host verified the running VMM and its API. The guest has yet to boot.

  booting @3;
  # The host is starting the guest and waiting for its supervisor.

  configured @4;
  # The supervisor accepted the workload configuration and awaits a start request.

  starting @5;
  # The start request may have reached the supervisor. Inspect it before retrying.

  running @6;
  # The supervisor has started the application. Check hasExitCode because
  # the application can exit while the VMM is still running.

  stopping @7;
  # Finish stopping the VMM without saving this launch's private disk.

  stopped @8;
  # The VMM has exited. The host can now release the remaining resources.

  removing @9;
  # Resume cleanup of the jail, drives and disk lease before deleting the record.

  conflict @10;
  # Recovery could not safely resume the instance. The error field explains why.

  configuring @11;
  # The verified supervisor is ready and is applying workload configuration.

  awaitingFlush @12;
  # The application exited successfully. Guest stop must still confirm the filesystem flush.

  flushed @13;
  # Stop the VMM and flush its replicated drives. Only sessions keep the private disk.
}
