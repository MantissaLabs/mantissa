#!/usr/bin/env bash
set -euo pipefail

# Install the same Firecracker and jailer pair that the guest release supports.
if [[ "$(uname -s)" != "Linux" ]]
then
  echo "Firecracker must be installed inside a Linux VM or on a Linux host." >&2
  exit 1
fi

FIRECRACKER_ARCH="$(uname -m)"
if [[ "${FIRECRACKER_ARCH}" != "aarch64" && "${FIRECRACKER_ARCH}" != "x86_64" ]]
then
  echo "Unsupported Firecracker architecture: ${FIRECRACKER_ARCH}" >&2
  exit 1
fi

FIRECRACKER_RELEASES="https://github.com/firecracker-microvm/firecracker/releases"
SCRIPT_DIRECTORY="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RELEASE_VERSION="$(sed -n 's/^[[:space:]]*"firecracker":[[:space:]]*"\([^"]*\)",[[:space:]]*$/\1/p' "$SCRIPT_DIRECTORY/../guest/release.json")"
FIRECRACKER_VERSION="v$RELEASE_VERSION"

if [[ ! "${FIRECRACKER_VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
then
  echo "Expected a Firecracker version in guest/release.json, got: ${RELEASE_VERSION}" >&2
  exit 1
fi

# Read only each version line because Firecracker also prints shutdown logs.
# Reinstall the pair if either binary is missing or reports another version.
if [[ "$(firecracker --version 2>/dev/null | head -n 1 || true)" == "Firecracker ${FIRECRACKER_VERSION}" ]] &&
   [[ "$(jailer --version 2>/dev/null | head -n 1 || true)" == "Jailer ${FIRECRACKER_VERSION}" ]]
then
  echo "Firecracker and jailer ${FIRECRACKER_VERSION} are already installed."
  exit 0
fi

FIRECRACKER_ARCHIVE="firecracker-${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}.tgz"
FIRECRACKER_URL="${FIRECRACKER_RELEASES}/download/${FIRECRACKER_VERSION}"
FIRECRACKER_TMP="$(mktemp -d)"
trap 'rm -rf "${FIRECRACKER_TMP}"' EXIT
cd "${FIRECRACKER_TMP}"

for file in "${FIRECRACKER_ARCHIVE}" "${FIRECRACKER_ARCHIVE}.sha256.txt"
do
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "${FIRECRACKER_URL}/${file}" -o "${file}"
done

sha256sum --check "${FIRECRACKER_ARCHIVE}.sha256.txt"
tar -xzf "${FIRECRACKER_ARCHIVE}"

platform="${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}"
for binary in firecracker jailer
do
  sudo install -m 0755 "release-${platform}/${binary}-${platform}" "/usr/local/bin/${binary}"
done

firecracker --version
jailer --version
