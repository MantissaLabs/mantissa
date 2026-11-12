#!/usr/bin/env bash
set -euo pipefail

# Share Aya's recommended binary installation between development VMs and CI.
if ! command -v cargo-binstall >/dev/null 2>&1
then
  cargo install cargo-binstall --locked
fi

# Avoid falling back to a source build that requires a matching system LLVM.
cargo binstall --no-confirm --disable-strategies compile bpf-linker
bpf-linker --version
