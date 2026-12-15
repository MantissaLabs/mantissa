#!/usr/bin/env bash
set -euo pipefail
umask 022

# Package the native release archive so APT installs the same binaries
# and embedded guest verification key as the standalone installer.
version="${1:?expected the Mantissa release version}"
dpkg --validate-version "$version"

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
output="$repo_root/target/distrib"
archive="mantissa-$(uname -m)-unknown-linux-gnu.tar.xz"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

cd "$output"
sha256sum --check "$archive.sha256"
tar -xJf "$archive" --strip-components=1 -C "$work"

cd "$work"
cp -R "$repo_root/dist/debian" debian

package=debian/mantissa
install -D -m 0755 -t "$package/usr/bin" mantissa mantissa-sandbox-init mantissa-guest
install -D -m 0755 debian/postinst "$package/DEBIAN/postinst"
install -D -m 0644 LICENSE "$package/usr/share/doc/mantissa/copyright"

# dpkg-gencontrol reads the package version from the Debian changelog.
maintainer="$(sed -n 's/^Maintainer: //p' debian/control)"
cat > debian/changelog <<CHANGELOG
mantissa ($version) stable; urgency=medium

  * Release Mantissa $version.

 -- $maintainer  $(date -R)
CHANGELOG
gzip -n -9 -c debian/changelog > "$package/usr/share/doc/mantissa/changelog.gz"

# Only mantissa links to host libraries. The sandbox helper and guest are static.
dpkg-shlibdeps "$package/usr/bin/mantissa"
dpkg-gencontrol -P"$package"
dpkg-deb --root-owner-group --build "$package" "$output"

cd "$output"
filename="mantissa_${version}_$(dpkg --print-architecture).deb"
sha256sum "$filename" > "$filename.sha256"
