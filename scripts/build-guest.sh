#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
cd "$repo_root"

# Guest delivery is explicit so host builds never compile or embed guest executables.
case "${1:-}" in
  archive|unpack|publish|fetch)
    exec cargo run --locked --package mantissa-guest-build --features registry -- "$@"
    ;;
esac

exec cargo run --locked --package mantissa-guest-build -- "$@"
