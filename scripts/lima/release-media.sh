# Checks local release media before any VM starts so setup cannot stage an incomplete set.
check_local_release_media() {
  local file

  for file in "${RELEASE_FILES[@]}"
  do
    if [[ ! -f "$RELEASE_MEDIA/$file" || -L "$RELEASE_MEDIA/$file" ]]
    then
      echo "Release media must contain a regular $file file at $RELEASE_MEDIA." >&2
      exit 1
    fi
  done
}

# Checks the whole download, including the public key used later to verify the guest.
archive_matches_release() {
  local archive="$1"
  local expected="$2"
  local checksum

  if command -v sha256sum >/dev/null 2>&1
  then
    checksum="$(sha256sum < "$archive")" || return 1
  else
    checksum="$(shasum -a 256 < "$archive")" || return 1
  fi

  [[ "${checksum%% *}" == "$expected" ]]
}

# Saves one verified archive on the host so every VM can reuse it, including on later runs.
download_release_archive() (
  set -e

  local digest="$1"
  local url="$2"
  local cache="${XDG_CACHE_HOME:-$HOME/.cache}/mantissa/lima"
  local archive="$cache/$digest.tar"
  local temporary

  if [[ -f "$archive" ]] && archive_matches_release "$archive" "$digest"
  then
    printf '%s\n' "$archive"
    return
  fi

  mkdir -p "$cache"
  temporary="$(mktemp "$cache/.download.XXXXXXXX")"
  trap 'rm -f -- "$temporary"' EXIT

  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent \
    --show-error --location --retry 3 --output "$temporary" "$url"
  if ! archive_matches_release "$temporary" "$digest"
  then
    echo 'The Lima release archive does not match the checksum in guest/lima-images.release.' >&2
    return 1
  fi

  mv -f -- "$temporary" "$archive"
  printf '%s\n' "$archive"
)

# Finds the example files before VM setup so every running VM can receive the same bundle.
prepare_release_media() {
  local release="$REPO/guest/lima-images.release"
  local prepared_media="$REPO/.lima/firecracker-media"
  local digest url extra

  if [[ -n "$RELEASE_MEDIA" ]]
  then
    check_local_release_media
    return
  fi

  if [[ ! -f "$release" ]]
  then
    if [[ -d "$prepared_media" ]]
    then
      RELEASE_MEDIA="$prepared_media"
      check_local_release_media
      echo "Using local Firecracker example files from $RELEASE_MEDIA."
      return
    fi

    echo 'Firecracker example files are unavailable for this checkout.' >&2
    return
  fi

  if ! read -r digest url extra < "$release"
  then
    echo "Unable to read the Lima release checksum and URL from $release." >&2
    exit 1
  fi

  if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]
  then
    echo "Expected a SHA-256 checksum in $release." >&2
    exit 1
  fi

  if [[ "$url" != https://* || -n "$extra" ]]
  then
    echo "Expected one HTTPS download URL after the checksum in $release." >&2
    exit 1
  fi

  RELEASE_ARCHIVE="$(download_release_archive "$digest" "$url")"
}

# Installs the default Mantissa config and registry trust before the developer starts the daemon.
# Stage the same release files on each VM so any joined node can run the seed script.
provision_mantissa() {
  local name="$1"
  local provision=(sudo bash /mantissa/scripts/provision-lima-mantissa.sh)

  if ! limactl shell "$name" true >/dev/null 2>&1
  then
    echo "Mantissa provisioning deferred for stopped VM $name."
    return 0
  fi

  if [[ -n "$RELEASE_MEDIA" ]]
  then
    COPYFILE_DISABLE=1 tar --format=ustar -C "$RELEASE_MEDIA" -cf - "${RELEASE_FILES[@]}" | \
      limactl shell --workdir /mantissa "$name" "${provision[@]}" --stage-media
    return
  fi

  if [[ -n "$RELEASE_ARCHIVE" ]]
  then
    limactl shell --workdir /mantissa "$name" "${provision[@]}" --stage-media < "$RELEASE_ARCHIVE"
    return
  fi

  limactl shell --workdir /mantissa "$name" "${provision[@]}"
}
