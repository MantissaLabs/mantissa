#!/usr/bin/env bash
set -euo pipefail

target="${CARGO_DIST_TARGET:?CARGO_DIST_TARGET must be set by cargo-dist}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/.." && pwd)"
out_dir="$repo_root/target/dist/mantissa"
release_dir="$repo_root/target/$target/release"

# Embed the public key so a fresh node can verify an official guest without
# a separate key file.
guest_dir="$repo_root/target/guest-release"
MANTISSA_GUEST_VERIFICATION_KEY="$(cat "$guest_dir/guest-verification-key.pem")"
export MANTISSA_GUEST_VERIFICATION_KEY

rustup target add --toolchain stable "$target"

cargo +stable build \
  --locked \
  --release \
  --target "$target" \
  --package mantissa-cli \
  --bin mantissa \
  --package mantissa-sandbox \
  --bin mantissa-sandbox-init

mkdir -p "$out_dir"
install -m 0755 "$release_dir/mantissa" "$out_dir/mantissa"
install -m 0755 "$release_dir/mantissa-sandbox-init" "$out_dir/mantissa-sandbox-init"
install -m 0755 "$guest_dir/mantissa-guest-init" "$out_dir/mantissa-guest"
