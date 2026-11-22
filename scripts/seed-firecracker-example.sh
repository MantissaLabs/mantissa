#!/usr/bin/env bash
set -euo pipefail

media="${MANTISSA_FIRECRACKER_MEDIA:-/usr/share/mantissa/images}"

mantissa images import "$media/busybox.oci.tar" --as examples/busybox:1.37.0
mantissa guest install "$media/guest.oci.tar" --verify-with "$media/guest-verification-key.pem" --if-unset
