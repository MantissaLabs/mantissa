# mantissa-guest-build

Build and package a custom Firecracker guest for your cluster.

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

Combine both builds and sign the OCI index with your own ML-DSA-65 key.
Use a PKCS#8 private key in DER format and its public key in PEM format.

```sh
./scripts/build-guest.sh index ./guest-layout ./arm64-build ./amd64-build
./scripts/build-guest.sh archive ./guest-layout ./guest.oci.tar \
    ./signing-key.der ./verification-key.pem
```

The archive includes both architectures, the signed index, and its
signature. Use the archive and public key to
[install the guest](../../docs/registry.md#select-a-firecracker-guest)
once for the cluster.

## Verify and Test

Use `unpack` with a trusted public key to verify a signed archive
and extract the boot files for the local architecture. The output
directory must be new. Use `verify` for trusted native build output
because it runs the packaged init binary to check its build identity.

```sh
./scripts/build-guest.sh unpack ./guest.oci.tar ./verified-guest \
    ./verification-key.pem
cargo test -p mantissa-guest-build --features registry
```
