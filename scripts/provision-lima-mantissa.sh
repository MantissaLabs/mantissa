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

# Create a certificate authority (CA) for this VM and use it to sign a
# registry certificate that Docker can verify at each local address.
create_registry_identity() {
  local directory="$1"
  local registry_name="$2"

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -sha256 -days 3650 -subj '/CN=Mantissa Lima registry CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign' \
    -keyout "$directory/ca-key.pem" -out "$directory/ca.crt" 2>/dev/null

  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj '/CN=localhost' -keyout "$directory/server-key.pem" \
    -out "$directory/server.csr" 2>/dev/null
  cat > "$directory/server.conf" <<CONFIG
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$registry_name,DNS:localhost,IP:127.0.0.1,IP:::1
CONFIG
  openssl x509 -req -sha256 -days 825 -in "$directory/server.csr" \
    -CA "$directory/ca.crt" -CAkey "$directory/ca-key.pem" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$directory/server.conf" \
    -out "$directory/server.pem" 2>/dev/null

  # The registry uses server-key.pem for HTTPS. Keeping the CA signing key
  # would let anyone who obtained it issue other certificates Docker trusts.
  unlink "$directory/ca-key.pem"
  unlink "$directory/server.csr"
  unlink "$directory/server.conf"

  openssl verify -purpose sslserver -verify_hostname "$registry_name" -verify_ip 127.0.0.1 \
    -CAfile "$directory/ca.crt" "$directory/server.pem" >/dev/null
}

# Set up HTTPS for the local registry and install its CA certificate for Docker.
install_registry_tls() (
  local registry_root="$1"
  local docker_trust="$2"
  local identity="$registry_root/tls"
  local registry_name=registry.mantissa.localhost
  local temporary host

  umask 077
  install -d -m 0700 "$registry_root"
  exec 9>"$registry_root/.tls.lock"
  flock 9

  # All registry certificates cover 127.0.0.1. Check it first so we don't
  # mistake an expired certificate or a missing CA for a missing hostname.
  if [[ -d "$identity" ]]
  then
    openssl verify -verify_ip 127.0.0.1 -purpose sslserver \
      -CAfile "$identity/ca.crt" "$identity/server.pem" >/dev/null
  fi

  if [[ ! -d "$identity" ]] || ! openssl verify -verify_hostname "$registry_name" \
      -CAfile "$identity/ca.crt" "$identity/server.pem" >/dev/null 2>&1
  then
    temporary="$(mktemp -d "$registry_root/.tls.XXXXXXXX")"
    trap 'rm -rf -- "$temporary"' EXIT
    create_registry_identity "$temporary" "$registry_name"

    # Adding a hostname requires a new certificate. Since the original CA
    # signing key was discarded, we also need to replace the CA.
    if [[ -d "$identity" ]]
    then
      mv -T --exchange --no-copy "$temporary" "$identity"
      trap - EXIT
      echo "Saved the previous registry certificates in $temporary."
      echo "Restart Mantissa to load the new registry certificate."
    else
      mv -T "$temporary" "$identity"
    fi
  fi

  # Docker looks up CA certificates by host and port, even when several
  # names point to the same registry.
  for host in "$registry_name" localhost 127.0.0.1
  do
    install -d -m 0755 "$docker_trust/$host:6581"
    install -m 0644 "$identity/ca.crt" "$docker_trust/$host:6581/ca.crt"
  done
)

# Verify each file transferred by Lima before installing it for the tests and example.
stage_release_media() (
  local destination=/usr/share/mantissa/images
  local temporary
  local file
  local checksum
  local files=(guest.oci.tar guest-verification-key.pem)

  if [[ "${1:-}" == --with-busybox ]]
  then
    files+=(busybox.oci.tar)
  fi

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
install_registry_tls /var/lib/mantissa/registry /etc/docker/certs.d
install_mantissa_config /etc/mantissa "$script_directory/lima/registry.ron"

if [[ "${1:-}" == --stage-media ]]
then
  stage_release_media "${2:-}"
fi
