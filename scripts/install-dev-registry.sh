#!/usr/bin/env bash
set -euo pipefail
set +x

REGISTRY_HOST="lima-mantissa-1.internal:5000"
REGISTRY_VERSION="v2.1.23"

# Creates reusable TLS, signing keys, and accounts before contacting any Lima VM.
# This provisioning script uses the host's OpenSSL without building Rust on the host.
prepare_state() (
  local state="$1"
  local parent
  local temporary
  local role
  local checkout

  umask 077
  parent="$(dirname -- "$state")"
  mkdir -p "$parent"
  state="$(cd -- "$parent" && pwd -P)/$(basename -- "$state")"
  checkout="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
  if [[ "$state" == "$checkout" || "$state" == "$checkout/"* ]]
  then
    echo 'Development registry state must stay outside the shared checkout.' >&2
    exit 1
  fi

  if [[ -d "$state" ]]
  then
    if [[ ! -f "$state/ready" ]]
    then
      echo "Incomplete registry state at $state. Restore it before provisioning." >&2
      exit 1
    fi

    openssl verify -CAfile "$state/ca.crt" "$state/server.crt" >/dev/null
    openssl x509 -checkend 86400 -noout -in "$state/server.crt" >/dev/null || {
      echo "The development registry certificate expires within one day. Renew the saved certificate before provisioning." >&2
      exit 1
    }

    exit 0
  fi

  temporary="$(mktemp -d "$parent/.registry.XXXXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT

  cat > "$temporary/openssl.cnf" <<'CONFIG'
[req]
distinguished_name = dn
[dn]
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:lima-mantissa-1.internal,DNS:localhost,IP:127.0.0.1,IP:::1
CONFIG

  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
    -subj '/CN=Mantissa development registry CA' \
    -config "$temporary/openssl.cnf" -extensions ca_ext \
    -keyout "$temporary/ca.key" -out "$temporary/ca.crt" 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes \
    -subj '/CN=lima-mantissa-1.internal' \
    -keyout "$temporary/server.key" -out "$temporary/server.csr" 2>/dev/null
  openssl x509 -req -sha256 -days 825 -in "$temporary/server.csr" \
    -CA "$temporary/ca.crt" -CAkey "$temporary/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" \
    -extfile "$temporary/openssl.cnf" -extensions server_ext \
    -out "$temporary/server.crt" 2>/dev/null

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$temporary/signing.pem" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$temporary/signing.pem" -outform DER \
    -out "$temporary/boot-signing-key.der"
  openssl pkey -in "$temporary/signing.pem" -pubout -out "$temporary/boot-signing-key.pub"

  for role in boot-publisher boot-puller application-publisher application-puller
  do
    openssl rand -hex 32 > "$temporary/$role.password"
    openssl rand -hex 8 > "$temporary/$role.salt"
  done

  rm -f "$temporary/signing.pem" "$temporary/server.csr" "$temporary/openssl.cnf"
  touch "$temporary/ready"
  mv "$temporary" "$state"
)

# Installs client trust and protected accounts without changing Mantissa daemon configuration.
install_client() {
  local source="$1"
  local destination="$HOME/.config/mantissa/dev-registry"
  local role
  local password
  local signing_key

  install -d -m 0700 "$destination"
  install -m 0600 "$source/ca.crt" "$destination/ca.crt"
  install -m 0600 "$source/boot-signing-key.der" "$destination/boot-signing-key.der"
  install -m 0600 "$source/boot-signing-key.pub" "$destination/boot-signing-key.pub"

  for role in boot-publisher boot-puller application-publisher application-puller
  do
    password="$(cat "$source/$role.password")"
    signing_key=null
    if [[ "$role" == boot-publisher ]]
    then
      signing_key='"boot-signing-key.der"'
    fi

    cat > "$destination/$role.json" <<CONFIG
{
  "registry": "$REGISTRY_HOST",
  "certificate_authority": "ca.crt",
  "username": "$role",
  "password": "$password",
  "verification_key": "boot-signing-key.pub",
  "signing_key": $signing_key
}
CONFIG
    chmod 0600 "$destination/$role.json"
  done

  sudo install -d -m 0755 "/etc/docker/certs.d/$REGISTRY_HOST"
  sudo install -m 0644 "$source/ca.crt" "/etc/docker/certs.d/$REGISTRY_HOST/ca.crt"
  sudo install -m 0644 "$source/ca.crt" /usr/local/share/ca-certificates/mantissa-dev-registry.crt
  sudo update-ca-certificates >/dev/null

  echo "Development registry settings: $destination"
}

# Installs the pinned standalone registry so it survives Mantissa and Docker downtime.
install_server() {
  local source="$1"
  local architecture
  local checksum
  local role
  local salt
  local hash
  local changed=0
  local name

  case "$(uname -m)" in
    aarch64)
      architecture=arm64
      checksum=b66d90c4641173c12e5af91357b23d716b345228b093bf0c73b5b9d51d6cc1ff
      ;;
    x86_64)
      architecture=amd64
      checksum=1f6bab0b9eee426d0785de701ff510df5c02bdb8d7287494a582634abfc5d638
      ;;
    *)
      echo 'The development registry requires Linux ARM64 or AMD64.' >&2
      return 1
      ;;
  esac

  if ! printf '%s  %s\n' "$checksum" /usr/local/bin/zot | sha256sum --check --status 2>/dev/null
  then
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 \
      "https://github.com/project-zot/zot/releases/download/$REGISTRY_VERSION/zot-linux-$architecture" \
      -o "$source/zot"
    printf '%s  %s\n' "$checksum" "$source/zot" | sha256sum --check --status
    sudo install -m 0755 "$source/zot" /usr/local/bin/zot
    changed=1
  fi

  if ! getent passwd mantissa-registry >/dev/null
  then
    sudo useradd --system --home-dir /var/lib/mantissa-dev-registry \
      --no-create-home --shell /usr/sbin/nologin mantissa-registry
  fi

  sudo install -d -m 0750 -o mantissa-registry -g mantissa-registry /var/lib/mantissa-dev-registry
  sudo install -d -m 0750 -o root -g mantissa-registry /etc/mantissa/dev-registry
  : > "$source/htpasswd"

  for role in boot-publisher boot-puller application-publisher application-puller
  do
    salt="$(cat "$source/$role.salt")"
    hash="$(openssl passwd -6 -salt "$salt" -stdin < "$source/$role.password")"
    printf '%s:%s\n' "$role" "$hash" >> "$source/htpasswd"
  done

  cat > "$source/config.json" <<'CONFIG'
{
  "distSpecVersion": "1.1.1",
  "storage": {
    "rootDirectory": "/var/lib/mantissa-dev-registry",
    "gc": true
  },
  "http": {
    "address": "0.0.0.0",
    "port": "5000",
    "tls": {
      "cert": "/etc/mantissa/dev-registry/server.crt",
      "key": "/etc/mantissa/dev-registry/server.key"
    },
    "auth": {
      "htpasswd": { "path": "/etc/mantissa/dev-registry/htpasswd" }
    },
    "accessControl": {
      "repositories": {
        "boot/**": {
          "policies": [
            { "users": ["boot-publisher"], "actions": ["read", "create", "update"] },
            { "users": ["boot-puller"], "actions": ["read"] }
          ]
        },
        "applications/**": {
          "policies": [
            { "users": ["application-publisher"], "actions": ["read", "create", "update"] },
            { "users": ["application-puller"], "actions": ["read"] }
          ]
        }
      }
    }
  },
  "log": { "level": "warn" }
}
CONFIG

  for name in config.json htpasswd server.crt server.key
  do
    if ! sudo cmp -s "$source/$name" "/etc/mantissa/dev-registry/$name"
    then
      changed=1
    fi

    sudo install -m 0640 -o root -g mantissa-registry "$source/$name" "/etc/mantissa/dev-registry/$name"
  done

  cat > "$source/mantissa-dev-registry.service" <<'SERVICE'
[Unit]
Description=Mantissa development OCI registry
After=network.target

[Service]
User=mantissa-registry
Group=mantissa-registry
ExecStart=/usr/local/bin/zot serve /etc/mantissa/dev-registry/config.json
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mantissa-dev-registry
UMask=0077

[Install]
WantedBy=multi-user.target
SERVICE

  if ! sudo cmp -s "$source/mantissa-dev-registry.service" /etc/systemd/system/mantissa-dev-registry.service
  then
    changed=1
  fi

  sudo install -m 0644 "$source/mantissa-dev-registry.service" /etc/systemd/system/mantissa-dev-registry.service
  sudo systemctl daemon-reload
  sudo systemctl enable mantissa-dev-registry.service >/dev/null

  if [[ "$changed" == 1 ]]
  then
    sudo systemctl restart mantissa-dev-registry.service
  else
    sudo systemctl start mantissa-dev-registry.service
  fi
}

# Receives only the selected host-local state through a private temporary transfer directory.
receive_state() (
  local mode="$1"
  local temporary

  umask 077
  temporary="$(mktemp -d)"
  trap 'rm -rf -- "$temporary"' EXIT
  tar -xf - -C "$temporary"
  install_client "$temporary"

  if [[ "$mode" == server ]]
  then
    install_server "$temporary"
  fi
)

case "${1:-}" in
  prepare)
    [[ $# == 2 ]]
    prepare_state "$2"
    ;;
  client|server)
    [[ "$(uname -s)" == Linux ]]
    receive_state "$1"
    ;;
  *)
    echo 'Usage: install-dev-registry.sh prepare <private-state-directory> | client | server' >&2
    exit 1
    ;;
esac
