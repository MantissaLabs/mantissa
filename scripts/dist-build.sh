#!/usr/bin/env bash
set -euo pipefail

target="${CARGO_DIST_TARGET:?CARGO_DIST_TARGET must be set by cargo-dist}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
out_dir="$repo_root/target/dist/mantissa"
release_dir="$repo_root/target/$target/release"
guest_dir="$repo_root/target/guest-release"

# Embed the public key so a fresh node can verify an official guest without
# a separate key file.
MANTISSA_GUEST_VERIFICATION_KEY="$(cat "$guest_dir/guest-verification-key.pem")"
export MANTISSA_GUEST_VERIFICATION_KEY

rustup target add --toolchain stable "$target"

cargo +stable build \
  --locked \
  --release \
  --target "$target" \
  --package mantissa-cli \
  --bin mantissa

mkdir -p "$out_dir"
install -m 0755 "$release_dir/mantissa" "$out_dir/mantissa"

# Docker runs the helper inside the workload image. Use the guest's static
# helper so the image doesn't need the host's shared libraries.
install -m 0755 "$guest_dir/guest/mantissa-sandbox-init" "$out_dir/mantissa-sandbox-init"
install -m 0755 "$guest_dir/guest/mantissa-guest-init" "$out_dir/mantissa-guest"
