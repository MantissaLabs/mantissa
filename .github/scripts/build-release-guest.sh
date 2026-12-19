#!/usr/bin/env bash
set -euo pipefail

# Each release runner builds its own architecture with the compiler and kernel
# tools specified in guest/release.json. Only the build output leaves the container.
version="$(jq -er .version guest/release.json)"
if [[ "${GITHUB_REF_NAME#v}" != "$version" ]]
then
  echo "The release tag must match the guest version $version." >&2
  exit 1
fi

output="$GITHUB_WORKSPACE/target/guest-release"
mkdir -p "$output"
printf '%s\n' "${GUEST_VERIFICATION_KEY:?Set the GUEST_VERIFICATION_KEY repository variable}" \
  > "$output/guest-verification-key.pem"

docker run --rm \
  --mount "type=bind,src=$GITHUB_WORKSPACE,dst=/src,readonly" \
  --mount "type=bind,src=$output,dst=/output" \
  --workdir /src \
  --env CARGO_TARGET_DIR=/tmp/target \
  --env MANTISSA_GUEST_SOURCE_REVISION="$GITHUB_SHA" \
  --env NUM_JOBS="$(nproc)" \
  rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 \
  bash -euc '
    apt-get update
    apt-get install -y --no-install-recommends \
      bc bison capnproto flex libcapnp-dev libelf-dev libssl-dev xz-utils

    # The runner needs to remove the container-created files after the job.
    trap "chown -R --reference=/output /output" EXIT
    ./scripts/build-guest.sh build /output/guest
    ./scripts/build-guest.sh build-nvidia /output/guest-nvidia
  '
