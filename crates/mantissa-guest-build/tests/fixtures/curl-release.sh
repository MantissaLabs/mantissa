#!/usr/bin/env bash
set -euo pipefail

# Serve the requested guest asset from disk and record each download for the cache tests.
url="${!#}"
while [[ "$1" != --output ]]
do
  shift
done

printf '%s\n' "$url" >> "$MANTISSA_TEST_LIMA_DOWNLOADS"
file="$MANTISSA_TEST_LIMA_MEDIA/${url##*/}"

if [[ "$file" == */guest.sha256 ]]
then
  if [[ ! -f "$file" ]]
  then
    printf 404
    exit 0
  fi

  printf 200
fi

cp "$file" "$2"
