#!/usr/bin/env bash
set -euo pipefail

media="${MANTISSA_FIRECRACKER_MEDIA:-/usr/share/mantissa/images}"
busybox="$media/busybox.oci.tar"

if [[ ! -f "$busybox" ]]
then
  # Pin the BusyBox 1.37.0 index so a later Docker Hub rebuild cannot change
  # the image assigned to the cluster's immutable example tag.
  busybox=docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
fi

mantissa images import "$busybox" --as examples/busybox:1.37.0
mantissa guest install "$media/guest.oci.tar" --verify-with "$media/guest-verification-key.pem" --if-unset
