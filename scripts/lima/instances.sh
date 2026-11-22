# Renders one Lima template with the chosen virtualization settings and guest setup.
# The user-v2 network connects the Mantissa nodes. vzNAT adds an optional interface.
write_vm_yaml() {
  local name="$1" ssh_port="$2" vm_type="$3" mount_type="$4"
  local enable_vznat="$5" enable_nested_virt="$6" destination="$7"

  cat > "${destination}" <<EOF
# ${name}
arch: "${ARCH}"
vmType: "${vm_type}"
cpus: ${CPUS}
memory: "${MEM}"
disk: "${DISK}"
EOF

  if [[ "${enable_nested_virt}" == "1" ]]; then
    printf '%s\n' 'nestedVirtualization: true' >> "${destination}"
  fi

  cat >> "${destination}" <<EOF
images:
  - location: "${IMAGE_URL}"
    arch: "${ARCH}"

# Shared network so VMs can ping each other.
networks:
EOF

  if [[ "${enable_vznat}" == "1" ]]; then
    printf '%s\n' '  - vzNAT: true' >> "${destination}"
  fi

  cat >> "${destination}" <<EOF
  - lima: user-v2

# Each VM's Docker Engine uses its own loopback registry.
portForwards:
  - guestPort: 6581
    ignore: true
mountType: "${mount_type}"
mounts:
  - location: "${REPO}"
    mountPoint: "/mantissa"
    writable: true

ssh:
  localPort: ${ssh_port}

EOF

  # Pass the final VM setting to provisioning so a validation fallback that
  # disables nested virtualization also skips Firecracker installation.
  cat >> "${destination}" <<EOF
provision:
  - mode: user
    script: |
      set -euxo pipefail
      ENABLE_NESTED_VIRT="${enable_nested_virt}"
EOF

  # Embed the guest commands so Lima keeps them with the saved instance template.
  sed '/./s/^/      /' "$LIMA_SCRIPTS/provision-guest.sh" >> "$destination"

  # Separate step to set hostname with ${name} (needs host-side expansion)
  cat >> "${destination}" <<EOF
  - mode: user
    script: |
      set -euxo pipefail
      if command -v hostnamectl >/dev/null 2>&1; then sudo hostnamectl set-hostname ${name}; fi
EOF
}

# Checks a generated template so the caller can retry if Lima rejects its settings.
validate_vm_yaml() {
  local YAML_PATH="$1"
  if ! limactl validate --help >/dev/null 2>&1; then
    echo "limactl validate is unavailable; skipping template validation." >&2
    return 1
  fi
  limactl validate --fill "${YAML_PATH}" >/dev/null
}

# Checks Lima's state so rerunning setup preserves existing instances.
vm_exists() {
  local NAME="$1"
  [[ -d "${LIMA_HOME:-${HOME}/.lima}/${NAME}" ]]
}

# Starts a missing VM, retrying with simpler virtualization settings when needed.
start_vm() {
  local NAME="$1" SSHPORT="$2"
  local TMPYAML VM_TYPE MOUNT_TYPE ENABLE_VZNAT ENABLE_NESTED_VIRT YAML_VALID

  if vm_exists "${NAME}"; then
    echo "Skipping ${NAME}: instance already exists."
    SKIPPED_COUNT=$((SKIPPED_COUNT + 1))
    return 0
  fi

  TMPYAML="$(mktemp -t "${NAME}.yaml.XXXXXX")"

  if host_supports_vz_stack; then
    VM_TYPE="vz"
    MOUNT_TYPE="virtiofs"
  else
    VM_TYPE="qemu"
    MOUNT_TYPE="9p"
  fi

  ENABLE_VZNAT=0
  if [[ "${VM_TYPE}" == "vz" && "${LIMA_ENABLE_VZNAT}" == "1" ]]; then
    ENABLE_VZNAT=1
  fi

  ENABLE_NESTED_VIRT=0
  if [[ "${VM_TYPE}" == "vz" && "${HOST_SUPPORTS_VZ_NESTED}" == "1" ]]; then
    ENABLE_NESTED_VIRT=1
  fi

  write_vm_yaml "${NAME}" "${SSHPORT}" "${VM_TYPE}" "${MOUNT_TYPE}" "${ENABLE_VZNAT}" "${ENABLE_NESTED_VIRT}" "${TMPYAML}"
  YAML_VALID=0
  if validate_vm_yaml "${TMPYAML}"; then
    YAML_VALID=1
  elif [[ "${ENABLE_NESTED_VIRT}" == "1" ]]; then
    echo "Nested virtualization config for ${NAME} failed validation; retrying with nested virtualization disabled." >&2
    ENABLE_NESTED_VIRT=0
    write_vm_yaml "${NAME}" "${SSHPORT}" "${VM_TYPE}" "${MOUNT_TYPE}" "${ENABLE_VZNAT}" "${ENABLE_NESTED_VIRT}" "${TMPYAML}"
    if validate_vm_yaml "${TMPYAML}"; then
      YAML_VALID=1
    fi
  fi

  if [[ "${YAML_VALID}" != "1" && "${VM_TYPE}" == "vz" ]]; then
    echo "Preferred Lima config for ${NAME} failed validation; falling back to qemu + 9p + user-v2." >&2
    VM_TYPE="qemu"
    MOUNT_TYPE="9p"
    ENABLE_VZNAT=0
    ENABLE_NESTED_VIRT=0
    write_vm_yaml "${NAME}" "${SSHPORT}" "${VM_TYPE}" "${MOUNT_TYPE}" "${ENABLE_VZNAT}" "${ENABLE_NESTED_VIRT}" "${TMPYAML}"
    if ! validate_vm_yaml "${TMPYAML}"; then
      echo "Generated fallback Lima config for ${NAME} could not be validated." >&2
    fi
  fi

  echo "Starting ${NAME} (SSH port ${SSHPORT}, vmType=${VM_TYPE}, mountType=${MOUNT_TYPE}, vzNAT=${ENABLE_VZNAT}, nestedVirtualization=${ENABLE_NESTED_VIRT})..."
  limactl start --name="${NAME}" "${TMPYAML}"
  CREATED_COUNT=$((CREATED_COUNT + 1))
  rm -f "${TMPYAML}"

  # Ensure any pre-existing SSH ControlMaster session is closed so future shells
  # pick up updated group membership (e.g. docker) without requiring a VM restart.
  local SSH_CONFIG="${LIMA_HOME:-${HOME}/.lima}/${NAME}/ssh.config"
  if [[ -f "${SSH_CONFIG}" ]]; then
    ssh -F "${SSH_CONFIG}" -O exit "lima-${NAME}" >/dev/null 2>&1 || true
  fi
}
