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
    MANTISSA_GUEST_SOURCE="$MANTISSA_GUEST_SOURCE" \
    MANTISSA_RUN_GUEST_TESTS=1 \
    MANTISSA_RUN_GUEST_NETWORK_TESTS=1 \
    MANTISSA_RUN_IMAGE_TESTS=1 \
    MANTISSA_RUN_IMAGE_DOCKER_TESTS=1 \
    "${volume_tests[@]}" \
    "$@"
fi

# Build the native guest with the compiler specified by this checkout. Lima
# installs stable Rust, which can move ahead of the version the guest requires.
build_local_guest() {
  local rust_version
  local command=build
  if [[ "$MANTISSA_GUEST_SOURCE" == nvidia ]]
  then
    command=build-nvidia
  fi
  local build=(bash scripts/build-guest.sh "$command" "$MANTISSA_GUEST_ARTIFACTS")

  rust_version="$(sed -n 's/^[[:space:]]*"rust":[[:space:]]*"\([^"]*\)".*/\1/p' guest/release.json)"
  if [[ ! "$rust_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
  then
    echo "Expected a Rust version in guest/release.json." >&2
    return 1
  fi

  if command -v rustup >/dev/null && [[ "$(rustc --version)" != "rustc $rust_version "* ]]
  then
    rustup run --install "$rust_version" "${build[@]}"
    return
  fi

  "${build[@]}"
}

if [[ $# -eq 0 ]]
then
  export MANTISSA_GUEST_SOURCE=checkout
elif [[ $# -eq 1 && "$1" == --nvidia-guest ]]
then
  export MANTISSA_GUEST_SOURCE=nvidia
elif [[ $# -eq 1 && "$1" == --release-guest ]]
then
  export MANTISSA_GUEST_SOURCE=release
else
  echo "Usage: $0 [--release-guest | --nvidia-guest]" >&2
  exit 2
fi

script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repository="$(cd -- "$script_directory/.." && pwd)"
cd "$repository"

if [[ "$(uname -s)" != Linux || ! -c /dev/kvm ]]
then
  echo 'Firecracker tests require a Linux development VM with working KVM.' >&2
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

if [[ "$MANTISSA_GUEST_SOURCE" != release ]]
then
  echo "Building the Firecracker guest from $repository"
  build_local_guest
else
  media="${MANTISSA_FIRECRACKER_MEDIA:-/usr/share/mantissa/images}"
  guest_archive="$media/guest.oci.tar"
  guest_key="$media/guest-verification-key.pem"

  if [[ ! -r "$guest_archive" || ! -r "$guest_key" ]]
  then
    echo "Release tests need guest.oci.tar and guest-verification-key.pem in $media." >&2
    exit 1
  fi

  echo "Testing the signed guest from $guest_archive"
  bash scripts/build-guest.sh unpack "$guest_archive" "$MANTISSA_GUEST_ARTIFACTS" "$guest_key"
fi

# Cargo accepts a TOML array here, preserving a checkout path that contains spaces.
runner_path="$script_directory/run-firecracker-tests.sh"
runner_path="${runner_path//\\/\\\\}"
runner_path="${runner_path//\"/\\\"}"
runner="target.$(uname -m)-unknown-linux-gnu.runner = [\"bash\", \"$runner_path\", \"--runner\"]"

test_options=(test --locked -p mantissa --features firecracker-tests)
privileged_test=(cargo --config "$runner" "${test_options[@]}")

if [[ "$MANTISSA_GUEST_SOURCE" == nvidia ]]
then
  "${privileged_test[@]}" --test guest nvidia_guest_requires_hardware -- --nocapture
  exit 0
fi

cargo test --locked -p mantissa-guest -p mantissa-guest-build --features mantissa-guest-build/registry
cargo build --locked -p mantissa-cli --bin mantissa --features mantissa/testkit

"${privileged_test[@]}" --test guest -- --nocapture --test-threads=1
"${privileged_test[@]}" --lib image_cache_boots_verified_filesystem_and_matches_docker_process_defaults -- --nocapture
"${privileged_test[@]}" --lib firecracker_ -- --nocapture --test-threads=1
"${privileged_test[@]}" --lib runtime_ownership -- --nocapture --test-threads=1
cargo "${test_options[@]}" --test registry_guest
cargo "${test_options[@]}" --lib registry_pull_survives_owner_loss_before_gossip

if [[ -v MANTISSA_RUN_REPLICATED_VOLUME_TESTS ]]
then
  "${privileged_test[@]}" --test volumes replicated_volume_guest_flush_survives_vm_termination -- --nocapture
fi
