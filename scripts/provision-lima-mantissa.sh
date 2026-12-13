#!/usr/bin/env bash
set -euo pipefail
set +x

# Enable the local registry on new VMs. Mantissa discovers the runtimes at startup.
install_mantissa_config() (
  local directory="$1"
  local profile="$2"
  local config="$directory/config.ron"
  local temporary

  if [[ -e "$config" || -L "$config" ]]
  then
    echo "Keeping the existing Mantissa config at $config."
    return
  fi

  install -d -m 0755 "$directory"
  temporary="$(mktemp "$directory/.config.XXXXXXXX")"
  trap 'rm -f -- "$temporary"' EXIT
  install -m 0644 "$profile" "$temporary"
  mv -nT "$temporary" "$config"
)

# Publish a complete TLS identity in one rename so a daemon cannot open half of it.
install_registry_tls() (
  local registry_root="$1"
  local docker_trust="$2"
  local identity="$registry_root/tls"
  local temporary

  umask 077
  install -d -m 0700 "$registry_root"
  exec 9>"$registry_root/.tls.lock"
  flock 9

  if [[ ! -d "$identity" ]]
  then
    temporary="$(mktemp -d "$registry_root/.tls.XXXXXXXX")"
    trap 'rm -rf -- "$temporary"' EXIT

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
      -sha256 -days 3650 -subj '/CN=Mantissa Lima registry CA' \
      -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
      -addext 'keyUsage=critical,keyCertSign' \
      -keyout "$temporary/ca-key.pem" -out "$temporary/ca.crt" 2>/dev/null
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
      -subj '/CN=localhost' -keyout "$temporary/server-key.pem" \
      -out "$temporary/server.csr" 2>/dev/null
    cat > "$temporary/server.conf" <<'CONFIG'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
CONFIG
    openssl x509 -req -sha256 -days 825 -in "$temporary/server.csr" \
      -CA "$temporary/ca.crt" -CAkey "$temporary/ca-key.pem" \
      -set_serial "0x$(openssl rand -hex 16)" -extfile "$temporary/server.conf" \
      -out "$temporary/server.pem" 2>/dev/null

    unlink "$temporary/ca-key.pem"
    unlink "$temporary/server.csr"
    unlink "$temporary/server.conf"
    mv -T "$temporary" "$identity"
  fi

  openssl verify -verify_ip 127.0.0.1 -purpose sslserver \
    -CAfile "$identity/ca.crt" "$identity/server.pem" >/dev/null
  install -d -m 0755 "$docker_trust"
  install -m 0644 "$identity/ca.crt" "$docker_trust/ca.crt"
)

# Check the staged files before making them available to the cluster seed script.
stage_release_media() (
  local destination=/usr/share/mantissa/images
  local temporary
  local file
  local checksum
  local files=(busybox.oci.tar guest.oci.tar guest-verification-key.pem)

  install -d -m 0755 "$destination"
  temporary="$(mktemp -d "$destination/.stage.XXXXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT
  tar -xf - -C "$temporary" -- SHA256SUMS "${files[@]}"
  for file in "${files[@]}"
  do
    checksum="$(awk -v name="$file" '$2 == name { print $1 }' "$temporary/SHA256SUMS")"
    if [[ ! "$checksum" =~ ^[a-fA-F0-9]{64}$ ]]
    then
      echo "Release media is missing a valid checksum for $file." >&2
      exit 1
    fi

    (cd "$temporary" && printf '%s  %s\n' "$checksum" "$file" | sha256sum --check --strict)
  done

  for file in "${files[@]}"
  do
    chmod 0644 "$temporary/$file"
    mv -T "$temporary/$file" "$destination/$file"
  done
)

script_directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
install_registry_tls /var/lib/mantissa/registry /etc/docker/certs.d/127.0.0.1:6581
install_mantissa_config /etc/mantissa "$script_directory/lima/registry.ron"

if [[ "${1:-}" == --stage-media ]]
then
  stage_release_media
fi
