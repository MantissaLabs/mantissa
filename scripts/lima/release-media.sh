RELEASE_FILES=(guest.oci.tar guest-verification-key.pem)

# Verify the guest files on the host before transfer and again inside each VM.
check_release_media() {
  local directory="$1"
  local file expected actual
  local hash=(shasum -a 256)

  if command -v sha256sum >/dev/null 2>&1
  then
    hash=(sha256sum)
  fi

  for file in SHA256SUMS "${RELEASE_FILES[@]}"
  do
    if [[ ! -f "$directory/$file" || -L "$directory/$file" ]]
    then
      echo "Release media must contain a regular $file file at $directory." >&2
      return 1
    fi
  done

  for file in "${RELEASE_FILES[@]}"
  do
    expected="$(awk -v name="$file" '$2 == name { print $1 }' "$directory/SHA256SUMS")"
    actual="$("${hash[@]}" < "$directory/$file")"

    if [[ "${actual%% *}" != "$expected" ]]
    then
      echo "$directory/$file does not match the checksum in SHA256SUMS." >&2
      return 1
    fi
  done
}

# Replace the VM's guest files only after verifying the complete transfer from the host.
stage_release_media() (
  local destination="$1"
  local busybox_option="${2:-}"
  local temporary file

  if [[ "$busybox_option" == --with-busybox ]]
  then
    RELEASE_FILES+=(busybox.oci.tar)
  fi

  install -d -m 0755 "$destination"
  temporary="$(mktemp -d "$destination/.stage.XXXXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT

  tar -xf - -C "$temporary" -- SHA256SUMS "${RELEASE_FILES[@]}"
  check_release_media "$temporary"

  for file in "${RELEASE_FILES[@]}"
  do
    chmod 0644 "$temporary/$file"
    mv "$temporary/$file" "$destination/"
  done

  # The seed script uses Docker Hub only when the VM has no local BusyBox archive.
  if [[ "$busybox_option" != --with-busybox ]]
  then
    rm -f -- "$destination/busybox.oci.tar"
  fi
)

# Cache the guest and its public key together so later setup runs can work offline.
download_release_media() (
  set -e

  local version="$1"
  local url="https://github.com/MantissaLabs/mantissa/releases/download/v$version"
  local cache="${XDG_CACHE_HOME:-$HOME/.cache}/mantissa/lima"
  local directory="$cache/v$version"
  local temporary status file
  local fetch=(curl --proto '=https' --proto-redir '=https' --tlsv1.2 --location
               --silent --show-error --retry 3)

  if [[ -d "$directory" ]]
  then
    check_release_media "$directory"
    printf '%s\n' "$directory"
    return
  fi

  mkdir -p "$cache"
  temporary="$(mktemp -d "$cache/.download.XXXXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT

  # A development checkout can refer to a guest that has yet to be released.
  status="$("${fetch[@]}" --write-out '%{http_code}' --output "$temporary/SHA256SUMS" "$url/guest.sha256")"
  if [[ "$status" == 404 ]]
  then
    echo "Guest v$version is unavailable. You can still build and test the guest from this checkout." >&2
    return
  fi

  if [[ "$status" != 200 ]]
  then
    echo "Cannot download $url/guest.sha256 (HTTP $status)." >&2
    return 1
  fi

  for file in "${RELEASE_FILES[@]}"
  do
    "${fetch[@]}" --fail --output "$temporary/$file" "$url/$file"
  done

  check_release_media "$temporary"
  mv "$temporary" "$directory"
  printf '%s\n' "$directory"
)

# Use the guest version selected by this checkout unless the developer supplies local files.
prepare_release_media() {
  local version
  STAGE_MEDIA_ARGS=(--stage-media)

  if [[ -n "$RELEASE_MEDIA" ]]
  then
    if [[ -f "$RELEASE_MEDIA/busybox.oci.tar" ]]
    then
      RELEASE_FILES+=(busybox.oci.tar)
      STAGE_MEDIA_ARGS+=(--with-busybox)
    fi

    check_release_media "$RELEASE_MEDIA"
    echo "Using local Firecracker files from $RELEASE_MEDIA."
    return
  fi

  # Only the top-level version names the release. The kernel has its own version.
  version="$(sed -n 's/^  "version":[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO/guest/release.json")"
  if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
  then
    echo "Expected a guest version in guest/release.json." >&2
    exit 1
  fi

  RELEASE_MEDIA="$(download_release_media "$version")"
}

# Install the registry configuration on each running VM and copy the guest when available.
provision_mantissa() {
  local name="$1"
  local provision=(sudo bash /mantissa/scripts/provision-lima-mantissa.sh)

  if ! limactl shell "$name" true >/dev/null 2>&1
  then
    echo "Mantissa provisioning deferred for stopped VM $name."
    return 0
  fi

  if [[ -z "$RELEASE_MEDIA" ]]
  then
    limactl shell --workdir /mantissa "$name" "${provision[@]}"
    return
  fi

  COPYFILE_DISABLE=1 tar --format=ustar -C "$RELEASE_MEDIA" -cf - SHA256SUMS "${RELEASE_FILES[@]}" | \
    limactl shell --workdir /mantissa "$name" "${provision[@]}" "${STAGE_MEDIA_ARGS[@]}"
}
