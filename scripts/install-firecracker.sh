#!/usr/bin/env bash
set -euo pipefail

# Share installation between Lima provisioning and upgrades on existing VMs.
# Set FIRECRACKER_VERSION to select a stable release instead of the latest one.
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
FIRECRACKER_VERSION="${FIRECRACKER_VERSION:-latest}"

# Resolve the release once so Firecracker, jailer, and their checksum use the
# same version even if a new release appears during installation.
if [[ "${FIRECRACKER_VERSION}" == "latest" ]]
then
  FIRECRACKER_RELEASE_URL="$(curl --proto '=https' --tlsv1.2 -fsSLI --retry 3 \
    -o /dev/null -w '%{url_effective}' "${FIRECRACKER_RELEASES}/latest")"
  FIRECRACKER_VERSION="${FIRECRACKER_RELEASE_URL##*/}"
fi

if [[ ! "${FIRECRACKER_VERSION}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
then
  echo "Expected a stable Firecracker version such as v1.18.0, got: ${FIRECRACKER_VERSION}" >&2
  exit 1
fi

# Read only each version line because Firecracker also prints shutdown logs.
# Reinstall the pair if either binary is missing or reports another version.
if [[ "$(firecracker --version 2>/dev/null | head -n 1 || true)" == "Firecracker ${FIRECRACKER_VERSION}" &&
      "$(jailer --version 2>/dev/null | head -n 1 || true)" == "Jailer ${FIRECRACKER_VERSION}" ]]
then
  echo "Firecracker and jailer ${FIRECRACKER_VERSION} are already installed."
  exit 0
fi

FIRECRACKER_ARCHIVE="firecracker-${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}.tgz"
FIRECRACKER_URL="${FIRECRACKER_RELEASES}/download/${FIRECRACKER_VERSION}"
FIRECRACKER_TMP="$(mktemp -d)"
trap 'rm -rf "${FIRECRACKER_TMP}"' EXIT
cd "${FIRECRACKER_TMP}"

curl --proto '=https' --tlsv1.2 -fsSL --retry 3 \
  "${FIRECRACKER_URL}/${FIRECRACKER_ARCHIVE}" -o "${FIRECRACKER_ARCHIVE}"
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 \
  "${FIRECRACKER_URL}/${FIRECRACKER_ARCHIVE}.sha256.txt" -o "${FIRECRACKER_ARCHIVE}.sha256.txt"
sha256sum --check "${FIRECRACKER_ARCHIVE}.sha256.txt"
tar -xzf "${FIRECRACKER_ARCHIVE}"

sudo install -m 0755 \
  "release-${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}/firecracker-${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}" \
  /usr/local/bin/firecracker
sudo install -m 0755 \
  "release-${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}/jailer-${FIRECRACKER_VERSION}-${FIRECRACKER_ARCH}" \
  /usr/local/bin/jailer

firecracker --version
jailer --version
