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
    MANTISSA_DEV_REGISTRY_SETTINGS="$MANTISSA_DEV_REGISTRY_SETTINGS" \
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

export MANTISSA_DEV_REGISTRY_SETTINGS="${MANTISSA_DEV_REGISTRY_SETTINGS:-$HOME/.config/mantissa/dev-registry}"
export MANTISSA_GUEST_ARTIFACTS="${MANTISSA_GUEST_ARTIFACTS:-$repository/target/guest/$(uname -m)}"
export DOCKER_CONFIG="${DOCKER_CONFIG:-$MANTISSA_DEV_REGISTRY_SETTINGS/test-docker}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

if [[ ! -r "$MANTISSA_DEV_REGISTRY_SETTINGS/boot-publisher.json" || ! -r "$MANTISSA_DEV_REGISTRY_SETTINGS/boot-puller.json" ]]
then
  echo 'The local registry is not provisioned. Run setup-dev-cluster.sh from the Lima host first.' >&2
  exit 1
fi

install -d -m 0700 "$DOCKER_CONFIG"
sudo -n true
bash scripts/build-guest.sh build "$MANTISSA_GUEST_ARTIFACTS"
cargo test --locked -p mantissa-guest -p mantissa-guest-build --features mantissa-guest-build/registry
bash scripts/build-guest.sh publish "$MANTISSA_GUEST_ARTIFACTS/oci" \
  "lima-mantissa-1.internal:5000/boot/development:$(uname -m)" \
  "$MANTISSA_DEV_REGISTRY_SETTINGS/boot-publisher.json" \
  > "$MANTISSA_GUEST_ARTIFACTS/development-reference"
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

if [[ -v MANTISSA_RUN_REPLICATED_VOLUME_TESTS ]]
then
  cargo --config "$runner" test --locked -p mantissa --features firecracker-tests \
    --test volumes replicated_volume_guest_flush_survives_vm_termination -- --nocapture
fi
