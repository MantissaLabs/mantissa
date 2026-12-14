# Prints the next commands using the node count and release selected by setup.
print_setup_instructions() {
  local i

  echo
  echo "Requested ${COUNT} VM(s): created ${CREATED_COUNT}, already present ${SKIPPED_COUNT}."
  echo
  echo "Shell from host:"
  for i in $(seq 1 "${COUNT}"); do
    echo "  limactl shell --workdir /mantissa mantissa-${i}"
  done
  echo
  echo "SSH from host:"
  for i in $(seq 1 "${COUNT}"); do
    echo "  ssh -p $((SSH_BASE + i)) \$(whoami)@127.0.0.1   # then cd /mantissa"
  done
  cat <<'START'

Build once from inside a VM:
  cargo build -p mantissa-cli --bin mantissa
Start Mantissa inside each VM (open a new shell so the build is on PATH):
  sudo mantissa init --detach

VMs can reach each other via DNS and IP:
  ping -c1 lima-mantissa-2.internal     # from mantissa-1
  hostname -I                            # to see your VM's IP(s)

START

  if [[ "${COUNT}" -ge 2 ]]; then
    cat <<'JOIN'
Join example:
  # On mantissa-2:
  sudo mantissa token show
  # Copy the token

  # On mantissa-1 (use DNS name or IP):
  sudo mantissa join --anchor lima-mantissa-2.internal:6578 --join-token <TOKEN>
JOIN
  fi

  echo
  echo "Build and test the guest from this checkout inside a VM with KVM and Docker:"
  echo "  ./scripts/run-firecracker-tests.sh"

  if [[ -n "$RELEASE_MEDIA" ]]
  then
    echo
    echo "Test the signed guest copied to the VM during setup:"
    echo "  ./scripts/run-firecracker-tests.sh --release-guest"
    echo
    echo "After forming the cluster, run once on any node with the staged release files:"
    echo "  ./scripts/seed-firecracker-example.sh"
    echo "  mantissa services run examples/firecracker_service.ron"
  fi

  echo
  echo "Stop & delete all later with:"
  echo "  limactl stop $(printf 'mantissa-%s ' $(seq 1 "${COUNT}"))"
  echo "  limactl delete $(printf 'mantissa-%s ' $(seq 1 "${COUNT}"))"
}
