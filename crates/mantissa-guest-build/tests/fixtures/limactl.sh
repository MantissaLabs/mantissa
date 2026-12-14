#!/usr/bin/env bash
set -euo pipefail

# Keep each simulated VM's configuration and installed files across setup runs.
case "$1" in
  create|validate)
    exit 0
    ;;
  start)
    name="${2#--name=}"
    mkdir -p "$LIMA_HOME/$name"
    cp "$3" "$MANTISSA_TEST_LIMA_RECORDS-$name-config"
    ;;
  shell)
    shift

    if [[ "$1" == --workdir ]]
    then
      shift 2
    fi

    name="$1"
    shift

    if [[ "$1" == true ]]
    then
      [[ "$name" != mantissa-1 || "$MANTISSA_TEST_FIRST_VM_RUNNING" == 1 ]]
      exit
    fi

    [[ "$1" == sudo && "$2" == bash && "$3" == /mantissa/scripts/provision-lima-mantissa.sh ]]
    if [[ $# -eq 3 ]]
    then
      touch "$MANTISSA_TEST_LIMA_RECORDS-$name-configured"
      exit 0
    fi

    [[ "$4" == --stage-media ]]

    # shellcheck source=scripts/lima/release-media.sh
    source "$MANTISSA_TEST_LIMA_SCRIPTS/release-media.sh"
    stage_release_media "$LIMA_HOME/$name/images" "${5:-}"
    ;;
  *)
    echo "unexpected Lima fixture command: $1" >&2
    exit 99
    ;;
esac
