#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
cd "$repo_root"

# Guest delivery is explicit so host builds never compile or embed guest executables.
if [ "${1:-}" = "publish" ] || [ "${1:-}" = "fetch" ]
then
  exec cargo run --locked --package mantissa-guest-build --features registry -- "$@"
fi

exec cargo run --locked --package mantissa-guest-build -- "$@"
