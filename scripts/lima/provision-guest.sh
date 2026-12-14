# Upgrades Debian and installs the tools used to build and run Mantissa.
install_development_packages() {
  sudo apt-get update && sudo apt-get upgrade -y

  sudo apt-get install -y \
    bpftool bc bison build-essential ca-certificates capnproto curl \
    dmsetup e2fsprogs flex xfsprogs xz-utils git htop iputils-ping kmod \
    libcapnp-dev libclang-dev libdevmapper-dev libelf-dev libssl-dev linux-image-cloud-arm64 \
    linux-perf openssl pkg-config ripgrep util-linux wireguard gpg
}

# Creates missing groups before the VM user is granted access to KVM or local services.
ensure_group() {
  local group="$1"
  shift

  if ! getent group "$group" >/dev/null; then
    sudo groupadd "$@" "$group"
  fi
}

# Grants access to a service's socket when the VM user lacks its group membership.
add_user_to_group_if_needed() {
  local group="$1"
  if ! id -nG "$USER" | tr ' ' '\n' | grep -qx "$group"; then
    sudo usermod -aG "$group" "$USER"
  fi
}

# Installs the guest disk tool and Firecracker on VMs configured for nested KVM.
install_firecracker_tools() {
  # Debian backports supplies the umoci release used to prepare application disks.
  echo 'deb https://deb.debian.org/debian trixie-backports main' | \
    sudo tee /etc/apt/sources.list.d/mantissa-backports.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y -t trixie-backports umoci
  bash /mantissa/scripts/install-firecracker.sh

  ensure_group kvm --system
  sudo usermod -aG kvm "$USER"

  if [ ! -c /dev/kvm ]; then
    echo "Nested virtualization is enabled, but /dev/kvm is missing. Check the VM's kernel and host configuration." >&2
  fi
}

# Loads the volume drivers on this boot and future boots, then checks that they work.
enable_volume_drivers() {
  printf '%s\n' dm_mod ublk_drv | sudo tee /etc/modules-load.d/mantissa-volumes.conf > /dev/null
  sudo modprobe dm_mod
  sudo modprobe ublk_drv
  sudo udevadm settle

  if [ ! -c /dev/ublk-control ]; then
    echo "ublk_drv loaded but /dev/ublk-control was not created." >&2
    exit 1
  fi
  if [ ! -c /dev/mapper/control ]; then
    echo "dm_mod loaded but /dev/mapper/control was not created." >&2
    exit 1
  fi
  if [ ! -S /run/udev/control ]; then
    echo "udev is not available for device-mapper path creation." >&2
    exit 1
  fi
  if ! sudo dmsetup targets | awk '$1 == "linear" { found = 1 } END { exit !found }'; then
    echo "The kernel does not provide the device-mapper linear target." >&2
    exit 1
  fi
}

# Installs Docker Engine and its tools from the repository for the VM's Debian release.
install_docker() {
  local repository=https://download.docker.com/linux/debian
  local keyring=/etc/apt/keyrings/docker.gpg
  sudo install -m 0755 -d /etc/apt/keyrings
  if [ ! -f "$keyring" ]; then
    curl -fsSL "$repository/gpg" | sudo gpg --dearmor -o "$keyring"
  fi
  sudo chmod a+r "$keyring"

  local codename=""
  if [ -r /etc/os-release ]; then
    # shellcheck source=/dev/null
    source /etc/os-release
    codename="${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}"
  fi
  if [ -z "$codename" ] && command -v lsb_release >/dev/null 2>&1; then
    codename="$(lsb_release -cs)"
  fi
  if [ -z "$codename" ]; then
    echo "Unable to determine OS codename for Docker repository." >&2
    exit 1
  fi

  local architecture
  architecture="$(dpkg --print-architecture)"
  local source_line="deb [arch=$architecture signed-by=$keyring] $repository $codename stable"
  if ! grep -Fxq "$source_line" /etc/apt/sources.list.d/docker.list 2>/dev/null; then
    printf '%s\n' "$source_line" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
  fi
  sudo apt-get update
  sudo apt-get install -y \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

# Grants the VM user access to Docker and to Mantissa's local control socket.
configure_runtime_access() {
  ensure_group docker
  add_user_to_group_if_needed docker

  ensure_group mantissa --system
  add_user_to_group_if_needed mantissa
  sudo install -d -m 0750 -o root -g mantissa /var/lib/mantissa
}

# Makes Cargo and the shared Mantissa build available in new Lima shells.
configure_development_shell() {
  if ! command -v rustup >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  fi

  local profile
  local profiles=("$HOME/.bashrc" "$HOME/.profile")
  for profile in "${profiles[@]}"; do
    if ! grep -q 'cargo/bin' "$profile"; then
      # Write the variable references for the shell that later reads this profile.
      # shellcheck disable=SC2016
      echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> "$profile"
    fi
  done

  for profile in "${profiles[@]}"; do
    if ! grep -q 'MANTISSA_BIN=' "$profile"; then
      echo 'export MANTISSA_BIN="/mantissa/target/debug"' >> "$profile"
      # shellcheck disable=SC2016
      echo 'export PATH="$PATH:$MANTISSA_BIN"' >> "$profile"
    fi
  done

  # sudo also needs to find the Mantissa binary in the shared checkout.
  sudo ln -sfn /mantissa/target/debug/mantissa /usr/local/bin/mantissa

  for profile in "${profiles[@]}"; do
    if ! grep -q 'alias dockerclean=' "$profile"; then
      echo "alias dockerclean='docker rm -f \$(docker ps -aq)'" >> "$profile"
    fi
  done
}

# Installs the nightly eBPF build tools and the existing profiling and fuzzing tools.
install_rust_tools() {
  if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck source=/dev/null
    source "$HOME/.cargo/env"
  fi
  export PATH="$HOME/.cargo/bin:$PATH"

  rustup toolchain install nightly-aarch64-unknown-linux-gnu
  rustup component add rust-src --toolchain nightly-aarch64-unknown-linux-gnu
  bash /mantissa/scripts/install-bpf-linker.sh

  if ! cargo install --list | grep -q '^flamegraph v'; then
    cargo install flamegraph
  fi
  if ! cargo install --list | grep -q '^cargo-fuzz v'; then
    cargo install cargo-fuzz
  fi
}

install_development_packages
if [ "$ENABLE_NESTED_VIRT" = "1" ]; then
  install_firecracker_tools
fi
enable_volume_drivers

install_docker
configure_runtime_access
sudo systemctl enable docker.service
sudo systemctl start docker.service

configure_development_shell
install_rust_tools
