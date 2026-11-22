#!/usr/bin/env bash
set -euo pipefail

# Preserves explicit local settings when Cargo launches the privileged test executable.
if [[ "${1:-}" == --runner ]]
then
  shift
  volume_tests=()
  if [[ -v MANTISSA_RUN_REPLICATED_VOLUME_TESTS ]]
  then
    volume_tests=(MANTISSA_RUN_REPLICATED_VOLUME_TESTS=1)
  fi
  exec sudo -n env \
    PATH="$PATH" \
    RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
    CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
    DOCKER_CONFIG="$DOCKER_CONFIG" \
    MANTISSA_GUEST_ARTIFACTS="$MANTISSA_GUEST_ARTIFACTS" \
    MANTISSA_RUN_GUEST_TESTS=1 \
    MANTISSA_RUN_GUEST_NETWORK_TESTS=1 \
    MANTISSA_RUN_IMAGE_TESTS=1 \
    MANTISSA_RUN_IMAGE_DOCKER_TESTS=1 \
    "${volume_tests[@]}" \
    "$@"
fi

script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repository="$(cd -- "$script_directory/.." && pwd)"
cd "$repository"

if [[ "$(uname -s)" != Linux || ! -c /dev/kvm ]]
then
  echo 'Firecracker tests require a Linux development VM with working KVM.' >&2
  exit 1
fi

media="${MANTISSA_FIRECRACKER_MEDIA:-/usr/share/mantissa/images}"
guest_archive="$media/guest.oci.tar"
guest_key="$media/guest-verification-key.pem"

if [[ ! -r "$guest_archive" || ! -r "$guest_key" ]]
then
  echo "The Firecracker suite needs guest.oci.tar and guest-verification-key.pem in $media." >&2
  exit 1
fi

scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
export MANTISSA_GUEST_ARTIFACTS="$scratch/guest"
export DOCKER_CONFIG="${DOCKER_CONFIG:-$scratch/docker}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

install -d -m 0700 "$DOCKER_CONFIG"
sudo -n true
bash scripts/build-guest.sh unpack "$guest_archive" "$MANTISSA_GUEST_ARTIFACTS" "$guest_key"
cargo test --locked -p mantissa-guest -p mantissa-guest-build --features mantissa-guest-build/registry
cargo build --locked -p mantissa-cli --bin mantissa --features mantissa/testkit

# Cargo accepts a TOML array here, preserving a checkout path that contains spaces.
runner_path="$script_directory/run-firecracker-tests.sh"
runner_path="${runner_path//\\/\\\\}"
runner_path="${runner_path//\"/\\\"}"
runner="target.$(uname -m)-unknown-linux-gnu.runner = [\"bash\", \"$runner_path\", \"--runner\"]"

cargo --config "$runner" test --locked -p mantissa --features firecracker-tests \
  --test guest -- --nocapture --test-threads=1
cargo --config "$runner" test --locked -p mantissa --features firecracker-tests \
  --lib image_cache_boots_verified_filesystem_and_matches_docker_process_defaults -- --nocapture
cargo --config "$runner" test --locked -p mantissa --features firecracker-tests \
  --lib firecracker_ -- --nocapture --test-threads=1
cargo --config "$runner" test --locked -p mantissa --features firecracker-tests \
  --lib runtime_ownership -- --nocapture --test-threads=1
cargo test --locked -p mantissa --features firecracker-tests --test registry_guest
cargo test --locked -p mantissa --features firecracker-tests \
  --lib registry_pull_survives_owner_loss_before_gossip

if [[ -v MANTISSA_RUN_REPLICATED_VOLUME_TESTS ]]
then
  cargo --config "$runner" test --locked -p mantissa --features firecracker-tests \
    --test volumes replicated_volume_guest_flush_survives_vm_termination -- --nocapture
fi
