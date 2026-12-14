# mantissa-guest

Workload supervisor and host client for Firecracker microVMs.

This crate builds `mantissa-guest-init`, the first process the Linux
kernel runs from the guest's initramfs. It also provides the client the
Mantissa Firecracker backend uses to control that process.

## Boot and Workload Lifecycle

1. The guest starts init and checks whether the kernel can enforce the
   sandbox policy. Init listens for the host over Firecracker's vsock.
2. The host and guest check the protocol, guest build, and the identity
   of this boot before the guest accepts workload configuration.
3. The supervisor sets up the workload filesystem, mounts, and network
   from the host's configuration. It starts one workload per boot and
   reports its status, resource usage, logs, and exit result.

The host client also supports exec and attach. A new host connection can
read the workload's state while the guest is still running. The host
backend owns the VM itself, including boot files, the Firecracker
process, and its virtual devices.
[Firecracker backend](../../src/runtime/microvm/firecracker/)

## Build and Test

The `init` feature enables the Linux init binary. The `artifact`
feature exposes boot metadata and the checks the host uses to verify
boot files. The build tool packages init with the sandbox helper and
reference kernel. [Guest build tool](../mantissa-guest-build/README.md)

Run the guest crate tests on Linux from the repository root.

```sh
cargo test -p mantissa-guest --features artifact
```

On Linux with KVM, Docker and Firecracker, the
[local Firecracker tests](../../examples/README.md#run-the-firecracker-tests-in-lima)
build and boot the guest from the current checkout.

```sh
./scripts/run-firecracker-tests.sh
```

For a complete service you can run in a microVM, see the
[Firecracker example](../../examples/README.md#run-a-firecracker-service-in-lima).
