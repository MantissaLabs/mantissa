# mantissa-guest-build

Local build and packaging tool for Firecracker guest releases.

The tool builds `mantissa-guest-init` and `mantissa-sandbox-init` as
statically linked executables and puts them in the initramfs. It downloads
the Linux source for the version in the release file, checks its SHA-256
digest, and builds the kernel using the repository's guest configuration.
[Release file](../../guest/release.json) · [Kernel configuration](../../guest/kernel/)

The output includes the kernel, its configuration, the initramfs, and an
OCI layout that records the exact files needed to boot.

## Build a Guest

From the repository root on a native Linux ARM64 machine, run the
following command. Use the Rust, Cap'n Proto, GCC, binutils, and Make
versions in the release file.

```sh
./scripts/build-guest.sh build ./arm64-build
```

On a native Linux AMD64 machine, run the same command with
`./amd64-build` as the output directory. Build both outputs from the same
checkout. The build cache defaults to `$XDG_CACHE_HOME/mantissa/guest`
or `$HOME/.cache/mantissa/guest`. Set `MANTISSA_GUEST_CACHE` to use a
different directory outside the checkout.

## Package Both Architectures

On the publisher, combine the two outputs and sign the resulting OCI
index. Use the publisher's private signing key and its matching public
verification key.

```sh
./scripts/build-guest.sh index ./guest-layout ./arm64-build ./amd64-build
./scripts/build-guest.sh archive ./guest-layout ./guest.oci.tar \
    ./signing-key.der ./verification-key.pem
```

The archive includes both architectures, the signed index, and its
signature. Keep the private key on the publisher. The operator uses
the archive and public key to install the guest once for the cluster.
[Install a signed guest](../../docs/registry.md#select-a-firecracker-guest)

## Verify and Test

Use `unpack` with the publisher's public key to verify a signed archive
and extract the boot files for the local architecture. The output
directory must be new. Use `verify` for trusted native build output
because it runs the packaged init binary to check its build identity.

```sh
./scripts/build-guest.sh unpack ./guest.oci.tar ./verified-guest \
    ./verification-key.pem
cargo test -p mantissa-guest-build --features registry
```

The wrapper enables the `registry` feature for signing, unpacking, and
the explicit `publish` and `fetch` commands. Ordinary Mantissa builds
leave guest preparation to this tool.
