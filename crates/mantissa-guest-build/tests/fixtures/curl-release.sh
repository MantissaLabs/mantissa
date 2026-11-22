#!/usr/bin/env bash
set -euo pipefail

# Records the requested release and supplies its bytes without accessing the network.
url="${!#}"
while [[ "$1" != --output ]]
do
  shift
done

printf '%s\n' "$url" >> "$MANTISSA_TEST_LIMA_DOWNLOADS"
cp "$MANTISSA_TEST_LIMA_ARCHIVE" "$2"
