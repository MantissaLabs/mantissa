#!/usr/bin/env bash
set -euo pipefail

# Models Lima's create and shell commands without starting or contacting real VMs.
case "$1" in
  create|validate)
    exit 0
    ;;
  start)
    name="${2#--name=}"
    mkdir -p "$LIMA_HOME/$name"
    cp "$3" "$MANTISSA_TEST_REGISTRY_FILES-$name-config"
    ;;
  shell)
    shift

    if [[ "$1" == --workdir ]]
    then
      shift 2
    fi

    vm_name="$1"
    shift

    # A shell running true is the setup script's VM readiness check.
    if [[ "$1" == true ]]
    then
      [[ "$vm_name" != mantissa-1 || "$MANTISSA_TEST_REGISTRY_RUNNING" == 1 ]]
      exit
    fi

    [[ "$1" == bash && "$2" == /mantissa/scripts/install-dev-registry.sh ]]
    provisioning_mode="$3"

    # Record archive names only so provisioning tests never expose key contents.
    tar -tf - > "$MANTISSA_TEST_REGISTRY_FILES-$vm_name"
    printf '%s\n' "$provisioning_mode" > "$MANTISSA_TEST_REGISTRY_FILES-$vm_name-mode"
    ;;
  *)
    echo "unexpected Lima fixture command: $1" >&2
    exit 99
    ;;
esac
