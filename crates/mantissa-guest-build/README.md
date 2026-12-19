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

## Build a release with NVIDIA support

Build both guests on each native architecture from one checkout. For example,
on ARM64 run the following commands. Repeat on AMD64 using `amd64` in the
output paths.

```sh
./scripts/build-guest.sh build ./arm64/guest
./scripts/build-guest.sh build-nvidia ./arm64/guest-nvidia
```

The NVIDIA build also needs OpenSSL and its development headers.
It verifies the [pinned packages](../../guest/nvidia.sha256) before extracting
them. Package installation scripts never run. The kernel generates a temporary
key for its two compute modules. The builder deletes the private key after
signing and keeps only the kernel, configuration and driver files in the
artifact cache. The GPU guest includes NVIDIA's license in `/nvidia/copyright`.

To update the driver, choose a version available for both Ubuntu 24.04 CUDA
repositories, `sbsa` and `x86_64`. Verify the signed repository metadata and
update all eight package hashes and the
[driver file list](../mantissa-guest/src/nvidia.rs) together. Check the
firmware paths and CUDA library dependencies on both architectures.

Combine the two architectures and sign both indexes with the same release key.
The standard index includes the digest of its NVIDIA companion. Publish the
NVIDIA archive first under the same release tag in the repository with the
`-nvidia` suffix. Keep both archives together for offline installation.

```sh
./scripts/build-guest.sh release-indexes ./layouts ./arm64 ./amd64
for guest in guest-nvidia guest
do
    ./scripts/build-guest.sh archive "./layouts/$guest" "./$guest.oci.tar" \
        ./signing-key.der ./verification-key.pem
done
```

On a local KVM worker, run `./scripts/run-firecracker-tests.sh --nvidia-guest`
to boot the NVIDIA guest without assigning a GPU. The test checks that the
kernel accepts the signed driver and the driver reports the missing card.
Use a [real GPU](../../docs/gpu-setup.md#firecracker-gpu-passthrough) to
validate DMA, firmware loading, CUDA execution and reset before deployment.
