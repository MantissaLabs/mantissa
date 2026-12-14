#!/usr/bin/env bash
set -euo pipefail

# Defaults (override with flags)
COUNT=2
REPO="${HOME}/dev/mantissa"   # host path to the mantissa repo (mounted at /mantissa)
ARCH="aarch64"
CPUS=10
MEM="24GiB"
DISK="100GiB"
SSH_BASE=7200
IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-arm64.qcow2"
CREATED_COUNT=0
SKIPPED_COUNT=0
LIMA_ENABLE_VZNAT="${LIMA_ENABLE_VZNAT:-0}"
HOST_SUPPORTS_VZ_NESTED=0
RELEASE_MEDIA="${MANTISSA_FIRECRACKER_MEDIA:-}"
RELEASE_FILES=(guest.oci.tar guest-verification-key.pem)

# Explains how to size Lima VMs and locate the checkout and release files.
usage() {
  cat >&2 <<USAGE
Usage: $0 [-n COUNT] [-r /path/to/mantissa] [-i /path/to/release-media] [-P SSH_BASE] [-c CPUS] [-m MEM] [-d DISK]
Defaults: COUNT=2, REPO=\$HOME/dev/mantissa, SSH_BASE=7200, CPUS=10, MEM=24GiB, DISK=100GiB
Notes:
  - Prefers VZ + virtiofs on supported macOS hosts and falls back to QEMU + 9p otherwise.
  - Enables Lima nested virtualization automatically on supported M3+ macOS 15+ hosts.
  - Uses Debian 13's Linux 6.12 kernel and enables the ublk kernel module.
  - Installs the pinned Firecracker and jailer when nested virtualization is enabled.
  - Configures Mantissa for Firecracker on VMs with KVM and both binaries.
  - Gives each VM its own TLS identity for Mantissa's loopback registry.
  - Builds the guest from your checkout when you run the Firecracker tests.
  - Copies the signed guest to each running VM for the service example and release tests.
  - Uses .lima/firecracker-media/ when present. Pass -i to use a different local directory.
  - Mounts only the repo at /mantissa inside each VM.
  - Use "limactl shell --workdir /mantissa mantissa-N" to enter a VM.
  - Enables shared VM <-> VM network (user-v2) so VMs can ping each other.
  - Set LIMA_ENABLE_VZNAT=1 to add a secondary vzNAT interface on supported macOS hosts.
Examples:
  $0 -n 3
  $0 -n 3 -r /Users/you/dev/mantissa
USAGE
  exit 1
}

while getopts ":n:r:i:P:c:m:d:h" opt; do
  case $opt in
    n) COUNT="$OPTARG" ;;
    r) REPO="$OPTARG" ;;
    i) RELEASE_MEDIA="$OPTARG" ;;
    P) SSH_BASE="$OPTARG" ;;
    c) CPUS="$OPTARG" ;;
    m) MEM="$OPTARG" ;;
    d) DISK="$OPTARG" ;;
    h|*) usage ;;
  esac
done

if ! command -v limactl >/dev/null 2>&1; then
  echo "limactl not found. Install Lima first." >&2
  exit 1
fi

if [[ ! -d "$REPO" ]]; then
  echo "Repo path not found: $REPO" >&2
  exit 1
fi

LIMA_SCRIPTS="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/scripts/lima" && pwd)"
# shellcheck source=scripts/lima/host-capabilities.sh
source "$LIMA_SCRIPTS/host-capabilities.sh"
# shellcheck source=scripts/lima/instances.sh
source "$LIMA_SCRIPTS/instances.sh"
# shellcheck source=scripts/lima/release-media.sh
source "$LIMA_SCRIPTS/release-media.sh"
# shellcheck source=scripts/lima/instructions.sh
source "$LIMA_SCRIPTS/instructions.sh"

prepare_release_media

if host_supports_vz_stack &&
   lima_supports_nested_virtualization_config &&
   host_supports_vz_nested_virtualization
then
  HOST_SUPPORTS_VZ_NESTED=1
fi

# Create missing instances and provision Mantissa on each running VM.
for i in $(seq 1 "${COUNT}"); do
  NAME="mantissa-${i}"
  SSHPORT=$((SSH_BASE + i))
  start_vm "${NAME}" "${SSHPORT}"
  provision_mantissa "${NAME}"
done

print_setup_instructions
